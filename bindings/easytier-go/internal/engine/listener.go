package engine

import (
	"context"
	"net"

	"github.com/easytier/easytier/easytier-go/internal/coreabi"
)

type streamListener struct {
	dataPlaneResource
}

func (listener *streamListener) Accept() (net.Conn, error) {
	if listener.closed.Load() {
		return nil, net.ErrClosed
	}
	result, err := listener.instance.performOperation(
		context.Background(),
		coreabi.OperationTCPAccept,
		func(
			ctx context.Context,
			core dataPlaneCore,
		) (coreabi.OperationID, error) {
			return core.SubmitTCPAccept(
				ctx,
				listener.resource,
				^uint64(0),
			)
		},
	)
	if err != nil {
		return nil, err
	}
	return newStreamConn(listener.instance, result), nil
}

func (listener *streamListener) Addr() net.Addr {
	return net.TCPAddrFromAddrPort(listener.local)
}

func (instance *Instance) Listen(port uint16) (net.Listener, error) {
	result, err := instance.performOperation(
		context.Background(),
		coreabi.OperationTCPBind,
		func(
			ctx context.Context,
			core dataPlaneCore,
		) (coreabi.OperationID, error) {
			return core.SubmitTCPBind(ctx, port, ^uint64(0))
		},
	)
	if err != nil {
		return nil, err
	}
	return &streamListener{
		dataPlaneResource: newDataPlaneResource(instance, result),
	}, nil
}
