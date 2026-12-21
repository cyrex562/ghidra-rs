
/* (anonymous namespace)::itanium_demangle::ManglingParser<(anonymous
   namespace)::DefaultAllocator>::~ManglingParser() */

ManglingParser<(anonymous_namespace)::DefaultAllocator> * __thiscall
(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>::
~ManglingParser(ManglingParser<(anonymous_namespace)::DefaultAllocator> *this)

{
  ManglingParser<(anonymous_namespace)::DefaultAllocator> *pMVar1;
  ManglingParser<(anonymous_namespace)::DefaultAllocator> *pMVar2;
  ManglingParser<(anonymous_namespace)::DefaultAllocator> *pMVar3;
  
  pMVar1 = this + 0x328;
  pMVar2 = *(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x1328);
  while (pMVar2 != (ManglingParser<(anonymous_namespace)::DefaultAllocator> *)0x0) {
    while( true ) {
      pMVar3 = *(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)pMVar2;
      *(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x1328) = pMVar3;
      if (pMVar2 != pMVar1) break;
      pMVar2 = pMVar3;
      if (pMVar3 == (ManglingParser<(anonymous_namespace)::DefaultAllocator> *)0x0)
      goto LAB_100003514;
    }
    _free(pMVar2);
    pMVar2 = *(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x1328);
  }
LAB_100003514:
  *(undefined8 *)pMVar1 = 0;
  *(undefined8 *)(this + 0x330) = 0;
  *(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x1328) = pMVar1;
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
  if (*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x10) != this + 0x28) {
    _free(*(ManglingParser<(anonymous_namespace)::DefaultAllocator> **)(this + 0x10));
  }
  return this;
}

