
undefined8 * FUN_14003a920(undefined8 *param_1,longlong param_2,longlong param_3,undefined8 param_4)

{
  longlong *plVar1;
  undefined8 *puVar2;
  longlong *plVar3;
  longlong lVar4;
  longlong lVar5;
  uint uVar6;
  ulonglong uVar7;
  size_t _Size;
  undefined8 *puVar8;
  ulonglong uVar9;
  
  puVar8 = (undefined8 *)((longlong)(int)param_3 * 8 + *(longlong *)(param_2 + 0x10));
  uVar9 = *(longlong *)(param_2 + 0x18) - (longlong)puVar8;
  uVar6 = (int)uVar9 + 0xfU & 0xfffffff0;
  uVar7 = (ulonglong)uVar6;
  plVar1 = *(longlong **)(param_2 + 0x1330);
  lVar4 = plVar1[1];
  plVar3 = plVar1;
  if (0xfef < uVar7 + lVar4) {
    lVar4 = param_2;
    lVar5 = param_3;
    if (0xff0 < uVar6) {
      _Size = uVar7 + 0x10;
      puVar2 = malloc(_Size);
      if (puVar2 == (undefined8 *)0x0) {
LAB_14003aa1c:
                    /* WARNING: Subroutine does not return */
        FUN_1400030f0(_Size,lVar4,lVar5,param_4);
      }
      *puVar2 = *plVar1;
      puVar2[1] = 0;
      *plVar1 = (longlong)puVar2;
      goto LAB_14003a9e0;
    }
    _Size = 0x1000;
    plVar3 = malloc(0x1000);
    if (plVar3 == (longlong *)0x0) goto LAB_14003aa1c;
    *plVar3 = (longlong)plVar1;
    plVar3[1] = 0;
    *(longlong **)(param_2 + 0x1330) = plVar3;
    lVar4 = 0;
  }
  plVar3[1] = uVar7 + lVar4;
  puVar2 = (undefined8 *)(lVar4 + (longlong)plVar3);
LAB_14003a9e0:
  FUN_14000ff70(puVar2 + 2,puVar8,uVar9);
  *param_1 = puVar2 + 2;
  param_1[1] = (longlong)uVar9 >> 3;
  *(longlong *)(param_2 + 0x18) = param_3 * 8 + *(longlong *)(param_2 + 0x10);
  return param_1;
}

