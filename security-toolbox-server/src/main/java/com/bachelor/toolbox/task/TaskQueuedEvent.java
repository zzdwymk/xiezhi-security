package com.bachelor.toolbox.task;

/** A coalescible wake-up hint; the committed PENDING rows, not this event, are the queue. */
public record TaskQueuedEvent(Long taskId) {}
