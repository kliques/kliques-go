//go:build linux || darwin || freebsd

package main

import (
	"context"
	"errors"
	"fmt"
	"plugin"
	"reflect"

	"github.com/kliques/kliques-go/mcp"
)

func loadBootstrap(path string) (bootstrap, error) {
	if path == "" {
		return nil, errors.New("set KLIQUES_MCP_BOOTSTRAP_MODULE to a Go plugin exporting CreateKliquesClient()")
	}
	loaded, err := plugin.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open MCP bootstrap plugin: %w", err)
	}
	symbol, err := loaded.Lookup("CreateKliquesClient")
	if err != nil {
		return nil, errors.New("the MCP bootstrap plugin must export CreateKliquesClient()")
	}
	factory := reflect.ValueOf(symbol)
	factoryType := factory.Type()
	contextType := reflect.TypeOf((*context.Context)(nil)).Elem()
	operationsType := reflect.TypeOf((*mcp.Operations)(nil)).Elem()
	errorType := reflect.TypeOf((*error)(nil)).Elem()
	if factoryType.Kind() != reflect.Func || factoryType.NumIn() > 1 {
		return nil, errors.New("CreateKliquesClient must accept zero arguments or context.Context")
	}
	withContext := factoryType.NumIn() == 1
	if withContext && !factoryType.In(0).Implements(contextType) {
		return nil, errors.New("CreateKliquesClient argument must be context.Context")
	}
	if factoryType.NumOut() < 1 || factoryType.NumOut() > 2 || !factoryType.Out(0).Implements(operationsType) {
		return nil, errors.New("CreateKliquesClient must return mcp.Operations and may return an error")
	}
	if factoryType.NumOut() == 2 && !factoryType.Out(1).Implements(errorType) {
		return nil, errors.New("CreateKliquesClient's second return value must be error")
	}
	return func(ctx context.Context) (mcp.Operations, error) {
		var args []reflect.Value
		if withContext {
			args = append(args, reflect.ValueOf(ctx))
		}
		results := factory.Call(args)
		operations, _ := results[0].Interface().(mcp.Operations)
		if operations == nil {
			return nil, errors.New("CreateKliquesClient returned nil operations")
		}
		if len(results) == 2 {
			returned := results[1]
			nilable := returned.Kind() == reflect.Pointer || returned.Kind() == reflect.Interface || returned.Kind() == reflect.Map || returned.Kind() == reflect.Slice || returned.Kind() == reflect.Func || returned.Kind() == reflect.Chan
			if !nilable || !returned.IsNil() {
				return nil, returned.Interface().(error)
			}
		}
		return operations, nil
	}, nil
}
