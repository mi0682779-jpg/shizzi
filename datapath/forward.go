package datapath

// Fork build: global hotspot shaping enabled at 40 Mbps down / 5 Mbps up.
import (
	"net"
	"strconv"
	"time"

	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

const (
	maxInFlightTCP = 512
	defaultRcvWnd  = 0
	dialTimeout    = 10 * time.Second
	udpFlowTimeout = 60 * time.Second
	tcpCopyBufferSize = 32 * 1024
)

func installForwarders(netStack *stack.Stack, dialer *net.Dialer, traffic *TrafficManager) {
	tcpForwarder := tcp.NewForwarder(netStack, defaultRcvWnd, maxInFlightTCP,
		func(request *tcp.ForwarderRequest) { forwardTCP(request, dialer, traffic) })
	netStack.SetTransportProtocolHandler(tcp.ProtocolNumber, tcpForwarder.HandlePacket)

	udpForwarder := udp.NewForwarder(netStack,
		func(request *udp.ForwarderRequest) bool { return forwardUDP(request, dialer, traffic) })
	netStack.SetTransportProtocolHandler(udp.ProtocolNumber, udpForwarder.HandlePacket)
}

func forwardTCP(request *tcp.ForwarderRequest, dialer *net.Dialer, traffic *TrafficManager) {
	id := request.ID()
	clientIP := sourceOf(id)

	unauthorized := traffic != nil && traffic.portalRequiredFor(clientIP)
	isPortalHost := addressString(id.LocalAddress) == "192.0.2.1"

	// Intercepte HTTP (port 80) pour afficher le portail, même forcé via 192.0.2.1
	if id.LocalPort == 80 && traffic != nil && (unauthorized || isPortalHost) {
		var queue waiter.Queue
		endpoint, tcpipErr := request.CreateEndpoint(&queue)
		if tcpipErr != nil {
			request.Complete(true)
			return
		}
		request.Complete(false)

		client := gonet.NewTCPConn(&queue, endpoint)
		go traffic.servePortal(client, clientIP)
		return
	}

	// Client non autorisé : on coupe immédiatement HTTPS/autres ports (RST)
	// pour forcer Android/iOS à basculer sur la sonde HTTP port 80.
	if unauthorized {
		request.Complete(true)
		return
	}

	upstream, err := dialer.Dial("tcp", destinationOf(id))
	if err != nil {
		request.Complete(true)
		return
	}

	var queue waiter.Queue
	endpoint, tcpipErr := request.CreateEndpoint(&queue)
	if tcpipErr != nil {
		upstream.Close()
		request.Complete(true)
		return
	}
	request.Complete(false)

	client := gonet.NewTCPConn(&queue, endpoint)
	go relay(client, upstream, clientIP, traffic)
}

func forwardUDP(request *udp.ForwarderRequest, dialer *net.Dialer, traffic *TrafficManager) bool {
	id := request.ID()
	clientIP := sourceOf(id)
	bypassPortal := id.LocalPort == 53 // DNS normal reste autorisé
	unauthorized := traffic != nil && traffic.portalRequiredFor(clientIP)

	// Bloque QUIC (UDP 443) et DNS privé (UDP 853) tant que le client n'est pas autorisé
	if unauthorized && !bypassPortal {
		return false
	}

	upstream, err := dialer.Dial("udp", destinationOf(id))
	if err != nil {
		return false
	}

	var queue waiter.Queue
	endpoint, tcpipErr := request.CreateEndpoint(&queue)
	if tcpipErr != nil {
		upstream.Close()
		return false
	}

	client := gonet.NewUDPConn(&queue, endpoint)
	go relayDatagrams(client, upstream, clientIP, traffic, bypassPortal)
	return true
}

func relay(client, upstream net.Conn, clientIP string, traffic *TrafficManager) {
	defer client.Close()
	defer upstream.Close()

	done := make(chan struct{}, 2)

	go func() {
		copyStreamManaged(upstream, client, clientIP, directionUpload, traffic)
		done <- struct{}{}
	}()
	go func() {
		copyStreamManaged(client, upstream, clientIP, directionDownload, traffic)
		done <- struct{}{}
	}()

	<-done
}

func copyStreamManaged(
	dst, src net.Conn,
	clientIP string,
	dir direction,
	traffic *TrafficManager,
) {
	buffer := make([]byte, tcpCopyBufferSize)

	for {
		read, err := src.Read(buffer)
		if read > 0 {
			if traffic != nil && !traffic.waitAllowed(clientIP, dir, read) {
				return
			}

			written, writeErr := dst.Write(buffer[:read])
			if written > 0 && traffic != nil {
				traffic.account(clientIP, dir, written)
			}
			if writeErr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func relayDatagrams(
	client, upstream net.Conn,
	clientIP string,
	traffic *TrafficManager,
	bypassPortal bool,
) {
	defer client.Close()
	defer upstream.Close()

	done := make(chan struct{}, 2)

	go func() {
		copyDatagramsManaged(upstream, client, clientIP, directionUpload, traffic, bypassPortal)
		done <- struct{}{}
	}()
	go func() {
		copyDatagramsManaged(client, upstream, clientIP, directionDownload, traffic, bypassPortal)
		done <- struct{}{}
	}()

	<-done
}

func copyDatagramsManaged(
	dst, src net.Conn,
	clientIP string,
	dir direction,
	traffic *TrafficManager,
	bypassPortal bool,
) {
	buffer := make([]byte, maxDatagramSize)

	for {
		if err := src.SetReadDeadline(time.Now().Add(udpFlowTimeout)); err != nil {
			return
		}

		read, err := src.Read(buffer)
		if read > 0 {
			if traffic != nil {
				allowed := traffic.waitAllowed(clientIP, dir, read)
				if bypassPortal {
					allowed = traffic.waitAllowedWithPortalBypass(clientIP, dir, read, true)
				}
				if !allowed {
					return
				}
			}

			written, writeErr := dst.Write(buffer[:read])
			if written > 0 && traffic != nil {
				traffic.account(clientIP, dir, written)
			}
			if writeErr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

const maxDatagramSize = 65535

func destinationOf(id stack.TransportEndpointID) string {
	return net.JoinHostPort(
		addressString(id.LocalAddress),
		strconv.Itoa(int(id.LocalPort)),
	)
}

func sourceOf(id stack.TransportEndpointID) string {
	return addressString(id.RemoteAddress)
}

func addressString(address tcpip.Address) string {
	ip := net.IP(address.AsSlice())
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}
