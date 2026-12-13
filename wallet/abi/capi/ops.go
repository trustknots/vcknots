package main

/*
#include "wallet.h"
*/
import "C"

import (
	"context"

	"github.com/trustknots/vcknots/wallet/abi"
)

var operations = abi.NewOpTable(NewHost)

//export walletCall
func walletCall(ref C.uint64_t, op, request C.wallet_slice) C.wallet_buffer {
	name, err := copyBytes(op.data, op.len)
	if err != nil {
		return opErrorBuffer(err)
	}
	data, err := copyBytes(request.data, request.len)
	if err != nil {
		return opErrorBuffer(err)
	}
	response, err := operations.Call(context.Background(), uint64(ref), string(name), data)
	if err != nil {
		return opErrorBuffer(err)
	}
	return ownedBuffer(response)
}

func opErrorBuffer(err error) C.wallet_buffer {
	data, marshalErr := abi.Marshal(struct {
		Output any        `json:"output"`
		Error  *abi.Error `json:"error"`
	}{nil, abi.NewError(err)})
	if marshalErr != nil {
		panic(marshalErr)
	}
	return ownedBuffer(data)
}
