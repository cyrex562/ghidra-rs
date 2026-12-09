
undefined4 * __thiscall FUN_00401280(void *this,void *param_1,undefined4 *param_2)

{
  uint uVar1;
  undefined4 *puVar2;
  int iVar3;
  void *pvVar4;
  code *pcVar5;
  int iVar6;
  uint uVar7;
  void *pvVar8;
  uint uVar9;
  void *_Dst;
  
  iVar3 = *(int *)this;
  iVar6 = *(int *)((int)this + 4) - iVar3 >> 2;
  if (iVar6 == 0x3fffffff) {
                    /* WARNING: Subroutine does not return */
    FUN_004017c0();
  }
  uVar7 = *(int *)((int)this + 8) - iVar3 >> 2;
  uVar1 = iVar6 + 1;
  if (0x3fffffff - (uVar7 >> 1) < uVar7) goto LAB_004013d2;
  uVar7 = (uVar7 >> 1) + uVar7;
  uVar9 = uVar1;
  if (uVar1 <= uVar7) {
    uVar9 = uVar7;
  }
  if (0x3fffffff < uVar9) goto LAB_004013d2;
  uVar9 = uVar9 * 4;
  if (uVar9 == 0) {
    _Dst = (void *)0x0;
LAB_00401321:
    puVar2 = (undefined4 *)((int)_Dst + ((int)param_1 - iVar3 & 0xfffffffcU));
    *puVar2 = *param_2;
    pvVar4 = *(void **)this;
    if (param_1 == *(void **)((int)this + 4)) {
      memcpy(_Dst,pvVar4,(int)*(void **)((int)this + 4) - (int)pvVar4);
    }
    else {
      memcpy(_Dst,pvVar4,(int)param_1 - (int)pvVar4);
      memcpy(puVar2 + 1,param_1,*(int *)((int)this + 4) - (int)param_1);
    }
    pvVar4 = *(void **)this;
    if (pvVar4 == (void *)0x0) {
LAB_004013ab:
      *(void **)this = _Dst;
      *(void **)((int)this + 4) = (void *)((int)_Dst + uVar1 * 4);
      *(void **)((int)this + 8) = (void *)(uVar9 + (int)_Dst);
      return puVar2;
    }
    pvVar8 = pvVar4;
    if (((uint)((*(int *)((int)this + 8) - (int)pvVar4 >> 2) * 4) < 0x1000) ||
       (pvVar8 = *(void **)((int)pvVar4 + -4), (uint)((int)pvVar4 + (-4 - (int)pvVar8)) < 0x20)) {
      FUN_00402630(pvVar8);
      goto LAB_004013ab;
    }
  }
  else {
    if (uVar9 < 0x1000) {
      _Dst = (void *)FUN_004025e0(uVar9);
      goto LAB_00401321;
    }
    if (uVar9 + 0x23 <= uVar9) goto LAB_004013d2;
    iVar6 = FUN_004025e0(uVar9 + 0x23);
    if (iVar6 != 0) {
      _Dst = (void *)(iVar6 + 0x23U & 0xffffffe0);
      *(int *)((int)_Dst - 4) = iVar6;
      goto LAB_00401321;
    }
  }
  pcVar5 = (code *)swi(0x29);
  (*pcVar5)();
LAB_004013d2:
                    /* WARNING: Subroutine does not return */
  FUN_00401790();
}

