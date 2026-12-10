#pragma once

#include "portdog/src/collector.rs.h"

namespace portdog {

Snapshot collect_sockets();
rust::String start_event_capture();
EventBatch poll_event_capture();

}
