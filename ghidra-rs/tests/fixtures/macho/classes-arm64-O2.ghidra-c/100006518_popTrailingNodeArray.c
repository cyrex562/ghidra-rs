
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::popTrailingNodeArray(unsigned long) */

undefined1  [16] __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::popTrailingNodeArray
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
           *this,ulong param_1)

{
  void *pvVar1;
  undefined8 *puVar2;
  long lVar3;
  size_t sVar4;
  undefined8 *puVar5;
  ulong uVar6;
  undefined1 auVar7 [16];
  
  pvVar1 = (void *)(*(long *)(this + 0x10) + param_1 * 8);
  sVar4 = *(long *)(this + 0x18) - (long)pvVar1;
  uVar6 = (ulong)((int)sVar4 + 0xf) & 0xfffffff0;
  puVar5 = *(undefined8 **)(this + 0x1328);
  lVar3 = puVar5[1];
  puVar2 = puVar5;
  if (0xfef < uVar6 + lVar3) {
    if (0xff0 < uVar6) {
      puVar2 = _malloc(uVar6 + 0x10);
      if (puVar2 == (undefined8 *)0x0) {
LAB_1000065ec:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      *puVar2 = *puVar5;
      puVar2[1] = 0;
      *puVar5 = puVar2;
      goto LAB_1000065b0;
    }
    puVar2 = _malloc(0x1000);
    if (puVar2 == (undefined8 *)0x0) goto LAB_1000065ec;
    lVar3 = 0;
    *puVar2 = puVar5;
    puVar2[1] = 0;
    *(undefined8 **)(this + 0x1328) = puVar2;
  }
  puVar2[1] = lVar3 + uVar6;
  puVar2 = (undefined8 *)((long)puVar2 + lVar3);
LAB_1000065b0:
  _memmove(puVar2 + 2,pvVar1,sVar4);
  *(ulong *)(this + 0x18) = *(long *)(this + 0x10) + param_1 * 8;
  auVar7._8_8_ = (long)sVar4 >> 3;
  auVar7._0_8_ = puVar2 + 2;
  return auVar7;
}

