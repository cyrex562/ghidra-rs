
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
  long *plVar1;
  undefined8 *puVar2;
  long *plVar3;
  long lVar4;
  void *pvVar5;
  uint uVar6;
  ulong uVar7;
  size_t sVar8;
  undefined1 auVar9 [16];
  
  pvVar5 = (void *)(*(long *)(this + 0x10) + param_1 * 8);
  sVar8 = *(long *)(this + 0x18) - (long)pvVar5;
  uVar6 = (int)sVar8 + 0xfU & 0xfffffff0;
  uVar7 = (ulong)uVar6;
  plVar1 = *(long **)(this + 0x1330);
  lVar4 = plVar1[1];
  plVar3 = plVar1;
  if (0xfef < uVar7 + lVar4) {
    if (0xff0 < uVar6) {
      puVar2 = _malloc(uVar7 + 0x10);
      if (puVar2 == (undefined8 *)0x0) {
LAB_100006d50:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      *puVar2 = *plVar1;
      puVar2[1] = 0;
      *plVar1 = (long)puVar2;
      puVar2 = puVar2 + 2;
      goto LAB_100006d21;
    }
    plVar3 = _malloc(0x1000);
    if (plVar3 == (long *)0x0) goto LAB_100006d50;
    *plVar3 = (long)plVar1;
    plVar3[1] = 0;
    *(long **)(this + 0x1330) = plVar3;
    lVar4 = 0;
  }
  plVar3[1] = uVar7 + lVar4;
  puVar2 = (undefined8 *)((long)plVar3 + lVar4 + 0x10);
LAB_100006d21:
  _memmove(puVar2,pvVar5,sVar8);
  *(ulong *)(this + 0x18) = param_1 * 8 + *(long *)(this + 0x10);
  auVar9._8_8_ = (long)sVar8 >> 3;
  auVar9._0_8_ = puVar2;
  return auVar9;
}

