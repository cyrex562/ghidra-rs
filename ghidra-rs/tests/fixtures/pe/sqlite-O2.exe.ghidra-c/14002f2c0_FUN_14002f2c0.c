
void FUN_14002f2c0(longlong *param_1,int param_2,char param_3,uint param_4,uint *param_5)

{
  longlong lVar1;
  uint uVar2;
  uint uVar3;
  ulonglong uVar4;
  int iVar5;
  undefined8 **ppuVar6;
  longlong *plVar7;
  undefined8 uVar8;
  undefined8 *local_38;
  
  ppuVar6 = &local_38;
  if (*param_5 != 0) {
    return;
  }
  if (param_2 == 1) {
    uVar3 = 0;
  }
  else {
    if (param_2 == 0) {
      FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,
                    0x10416);
      *param_5 = 0xb;
      return;
    }
    iVar5 = (param_2 - 2U) - (param_2 - 2U) % (*(uint *)(param_1 + 7) / 5 + 1);
    uVar3 = iVar5 + (uint)(iVar5 + 1U == DAT_14011ca20 / *(uint *)((longlong)param_1 + 0x34)) + 2;
  }
  plVar7 = (longlong *)0x0;
  uVar2 = (**(code **)(*param_1 + 0x108))(*param_1,uVar3);
  if (uVar2 != 0) {
    *param_5 = uVar2;
    return;
  }
  if (*(char *)local_38[2] == '\0') {
    uVar3 = (param_2 + ~uVar3) * 5;
    if (-1 < (int)uVar3) {
      lVar1 = local_38[1];
      uVar4 = (ulonglong)uVar3;
      if ((param_3 != *(char *)(lVar1 + uVar4)) ||
         (uVar3 = *(uint *)(lVar1 + 1 + uVar4),
         (uVar3 >> 0x18 | (uVar3 & 0xff0000) >> 8 | (uVar3 & 0xff00) << 8 | uVar3 << 0x18) !=
         param_4)) {
        uVar3 = FUN_14000bb90((longlong)local_38,lVar1,ppuVar6,plVar7);
        *param_5 = uVar3;
        if (uVar3 == 0) {
          *(char *)(lVar1 + uVar4) = param_3;
          *(char *)(lVar1 + 1 + uVar4) = (char)(param_4 >> 0x18);
          *(char *)(lVar1 + 2 + uVar4) = (char)(param_4 >> 0x10);
          *(char *)(lVar1 + 3 + uVar4) = (char)(param_4 >> 8);
          *(char *)(lVar1 + 4 + uVar4) = (char)param_4;
        }
      }
      goto LAB_14002f3d1;
    }
    uVar8 = 0x10428;
  }
  else {
    uVar8 = 0x10423;
  }
  FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,uVar8);
  *param_5 = 0xb;
LAB_14002f3d1:
  if (local_38 != (undefined8 *)0x0) {
    if ((*(byte *)((longlong)local_38 + 0x34) & 0x20) == 0) {
      FUN_1400208a0(local_38);
    }
    else {
      lVar1 = local_38[5];
      *(int *)(lVar1 + 0x98) = *(int *)(lVar1 + 0x98) + -1;
      local_38[4] = *(undefined8 *)(lVar1 + 0xa8);
      *(undefined8 **)(lVar1 + 0xa8) = local_38;
      (**(code **)(**(longlong **)(lVar1 + 0x48) + 0x90))
                (*(longlong **)(lVar1 + 0x48),
                 (ulonglong)(*(int *)(local_38 + 6) - 1) * *(longlong *)(lVar1 + 0xc0),local_38[1]);
    }
  }
  return;
}

