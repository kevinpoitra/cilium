// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Cilium

package gateway_api

import (
	"context"
	"log/slog"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/handler"
	"sigs.k8s.io/controller-runtime/pkg/reconcile"
	gatewayv1 "sigs.k8s.io/gateway-api/apis/v1"

	"github.com/cilium/cilium/operator/pkg/gateway-api/helpers"
	"github.com/cilium/cilium/pkg/logging/logfields"
)

func EnqueueTLSSecrets(c client.Client, logger *slog.Logger) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		scopedLog := logger.With(
			logfields.Resource, obj.GetName(),
		)

		gw, ok := obj.(*gatewayv1.Gateway)
		if !ok {
			return nil
		}

		// Check whether Gateway is managed by Cilium
		if !hasMatchingController(ctx, c, controllerName, logger)(gw) {
			return nil
		}

		var reqs []reconcile.Request
		for _, l := range gw.Spec.Listeners {
			if l.TLS == nil {
				continue
			}
			for _, cert := range l.TLS.CertificateRefs {
				if !helpers.IsSecret(cert) {
					continue
				}
				s := types.NamespacedName{
					Namespace: helpers.NamespaceDerefOr(cert.Namespace, gw.Namespace),
					Name:      string(cert.Name),
				}
				reqs = append(reqs, reconcile.Request{NamespacedName: s})
				scopedLog.DebugContext(ctx, "Enqueued secret for gateway", logfields.Secret, s)
			}
		}
		return reqs
	})
}

func IsReferencedByCiliumGateway(ctx context.Context, c client.Client, logger *slog.Logger, obj *corev1.Secret) bool {
	gateways := getGatewaysForSecret(ctx, c, obj, logger)
	for _, gw := range gateways {
		if hasMatchingController(ctx, c, controllerName, logger)(gw) {
			return true
		}
	}

	return false
}

// EnqueueCAConfigMaps returns an event handler that enqueues CA ConfigMaps for sync
// when a Gateway with frontendValidation is created or updated.
func EnqueueCAConfigMaps(c client.Client, logger *slog.Logger) handler.EventHandler {
	return handler.EnqueueRequestsFromMapFunc(func(ctx context.Context, obj client.Object) []reconcile.Request {
		scopedLog := logger.With(
			logfields.Resource, obj.GetName(),
		)

		gw, ok := obj.(*gatewayv1.Gateway)
		if !ok {
			return nil
		}

		// Check whether Gateway is managed by Cilium
		if !hasMatchingController(ctx, c, controllerName, logger)(gw) {
			return nil
		}

		var reqs []reconcile.Request
		if gw.Spec.TLS == nil || gw.Spec.TLS.Frontend == nil {
			return reqs
		}

		addCARefsFromTLSConfig := func(tlsConfig *gatewayv1.TLSConfig) {
			if tlsConfig == nil || tlsConfig.Validation == nil {
				return
			}
			for _, caRef := range tlsConfig.Validation.CACertificateRefs {
				if !helpers.IsConfigMap(caRef) {
					continue
				}
				s := types.NamespacedName{
					Namespace: helpers.NamespaceDerefOr(caRef.Namespace, gw.Namespace),
					Name:      string(caRef.Name),
				}
				reqs = append(reqs, reconcile.Request{NamespacedName: s})
				scopedLog.DebugContext(ctx, "Enqueued CA ConfigMap for gateway", "configmap", s)
			}
		}

		addCARefsFromTLSConfig(&gw.Spec.TLS.Frontend.Default)
		for _, perPort := range gw.Spec.TLS.Frontend.PerPort {
			addCARefsFromTLSConfig(&perPort.TLS)
		}

		return reqs
	})
}

// getGatewaysForConfigMap returns all Gateways referencing the given ConfigMap as CA cert
func getGatewaysForConfigMap(ctx context.Context, c client.Client, obj client.Object, logger *slog.Logger) []*gatewayv1.Gateway {
	gwList := &gatewayv1.GatewayList{}
	if err := c.List(ctx, gwList); err != nil {
		logger.WarnContext(ctx, "Unable to list Gateways for ConfigMap", logfields.Error, err)
		return nil
	}

	var gateways []*gatewayv1.Gateway
	for i := range gwList.Items {
		gw := &gwList.Items[i]
		if gw.Spec.TLS == nil || gw.Spec.TLS.Frontend == nil {
			continue
		}

		checkTLSConfig := func(tlsConfig *gatewayv1.TLSConfig) bool {
			if tlsConfig == nil || tlsConfig.Validation == nil {
				return false
			}
			for _, caRef := range tlsConfig.Validation.CACertificateRefs {
				if !helpers.IsConfigMap(caRef) {
					continue
				}
				ns := helpers.NamespaceDerefOr(caRef.Namespace, gw.GetNamespace())
				if string(caRef.Name) == obj.GetName() && ns == obj.GetNamespace() {
					return true
				}
			}
			return false
		}

		if checkTLSConfig(&gw.Spec.TLS.Frontend.Default) {
			gateways = append(gateways, gw)
			continue
		}
		for _, perPort := range gw.Spec.TLS.Frontend.PerPort {
			if checkTLSConfig(&perPort.TLS) {
				gateways = append(gateways, gw)
				break
			}
		}
	}
	return gateways
}

// IsCAConfigMapReferencedByCiliumGateway returns true if the ConfigMap is referenced as CA cert by a Cilium Gateway
func IsCAConfigMapReferencedByCiliumGateway(ctx context.Context, c client.Client, logger *slog.Logger, obj *corev1.ConfigMap) bool {
	gateways := getGatewaysForConfigMap(ctx, c, obj, logger)
	for _, gw := range gateways {
		if hasMatchingController(ctx, c, controllerName, logger)(gw) {
			return true
		}
	}
	return false
}
