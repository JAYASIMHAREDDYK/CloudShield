package dev.cloudshield.gateway;

import java.util.concurrent.Callable;
import reactor.core.publisher.Mono;
import reactor.core.scheduler.Schedulers;

final class Blocking {
    private Blocking() {}

    static <T> Mono<T> io(Callable<T> task) {
        return Mono.fromCallable(task).subscribeOn(Schedulers.boundedElastic());
    }
}
