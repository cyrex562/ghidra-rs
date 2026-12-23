
undefined8 FUN_14002d8b0(longlong *param_1,uint param_2,char *param_3,uint *param_4)

{
  longlong lVar1;
  undefined8 uVar2;
  int iVar3;
  uint uVar4;
  undefined8 *local_30;
  
  uVar4 = 0;
  if (1 < param_2) {
    iVar3 = (param_2 - 2) - (param_2 - 2) % (*(uint *)(param_1 + 7) / 5 + 1);
    uVar4 = iVar3 + (uint)(iVar3 + 1U == DAT_14011ca20 / *(uint *)((longlong)param_1 + 0x34)) + 2;
  }
  uVar2 = (**(code **)(*param_1 + 0x108))(*param_1,uVar4,&local_30,0);
  if ((int)uVar2 == 0) {
    lVar1 = local_30[1];
    uVar4 = (param_2 + ~uVar4) * 5;
    if ((int)uVar4 < 0) {
      if ((*(byte *)((longlong)local_30 + 0x34) & 0x20) == 0) {
        FUN_1400208a0(local_30);
      }
      else {
        lVar1 = local_30[5];
        *(int *)(lVar1 + 0x98) = *(int *)(lVar1 + 0x98) + -1;
        local_30[4] = *(undefined8 *)(lVar1 + 0xa8);
        *(undefined8 **)(lVar1 + 0xa8) = local_30;
        (**(code **)(**(longlong **)(lVar1 + 0x48) + 0x90))
                  (*(longlong **)(lVar1 + 0x48),
                   (ulonglong)(*(int *)(local_30 + 6) - 1) * *(longlong *)(lVar1 + 0xc0));
      }
      uVar2 = 0x10455;
    }
    else {
      *param_3 = *(char *)(lVar1 + (ulonglong)uVar4);
      if (param_4 != (uint *)0x0) {
        uVar4 = *(uint *)(lVar1 + 1 + (ulonglong)uVar4);
        *param_4 = uVar4 >> 0x18 | (uVar4 & 0xff0000) >> 8 | (uVar4 & 0xff00) << 8 | uVar4 << 0x18;
      }
      if ((*(byte *)((longlong)local_30 + 0x34) & 0x20) == 0) {
        FUN_1400208a0(local_30);
      }
      else {
        lVar1 = local_30[5];
        *(int *)(lVar1 + 0x98) = *(int *)(lVar1 + 0x98) + -1;
        local_30[4] = *(undefined8 *)(lVar1 + 0xa8);
        *(undefined8 **)(lVar1 + 0xa8) = local_30;
        (**(code **)(**(longlong **)(lVar1 + 0x48) + 0x90))
                  (*(longlong **)(lVar1 + 0x48),
                   (ulonglong)(*(int *)(local_30 + 6) - 1) * *(longlong *)(lVar1 + 0xc0),local_30[1]
                  );
      }
      uVar2 = 0x1045d;
      if (0xfa < (byte)(*param_3 - 6U)) {
        return 0;
      }
    }
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar2);
    uVar2 = 0xb;
  }
  return uVar2;
}

