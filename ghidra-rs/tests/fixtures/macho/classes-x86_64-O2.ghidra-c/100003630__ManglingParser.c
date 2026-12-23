
/* (anonymous namespace)::itanium_demangle::ManglingParser<(anonymous
   namespace)::DefaultAllocator>::~ManglingParser() */

void __thiscall
(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>::
~ManglingParser(ManglingParser<(anonymous_namespace)::DefaultAllocator> *this)

{
  ManglingParser<(anonymous_namespace)::DefaultAllocator> *pMVar1;
  ManglingParser<(anonymous_namespace)::DefaultAllocator> *pMVar2;
  ManglingParser<(anonymous_namespace)::DefaultAllocator> *pMVar3;
  
  pMVar1 = this + 0x330;
  pMVar2 = *(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x1330);
  while (pMVar3 = pMVar2, pMVar3 != (ManglingParser<(anonymous_namespace)::DefaultAllocator> *)0x0)
  {
    pMVar2 = *(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)pMVar3;
    *(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x1330) = pMVar2;
    if (pMVar3 != pMVar1) {
      _free(pMVar3);
      pMVar2 = *(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x1330);
    }
  }
  *(undefined8 *)pMVar1 = 0;
  *(undefined8 *)(this + 0x338) = 0;
  *(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x1330) = pMVar1;
  if (*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x2d0) != this + 0x2e8) {
    _free(*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x2d0));
  }
  if (*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x298) != this + 0x2b0) {
    _free(*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x298));
  }
  if (*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x240) != this + 600) {
    _free(*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x240));
  }
  if (*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x128) != this + 0x140) {
    _free(*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x128));
  }
  if (*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x10) == this + 0x28) {
    return;
  }
  _free(*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x10));
  return;
}

