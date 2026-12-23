
void FUN_140069920(ulonglong *param_1,undefined8 *param_2,byte *param_3)

{
  longlong lVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  longlong *plVar5;
  ulonglong uVar6;
  longlong lVar7;
  char cVar8;
  int iVar9;
  ulonglong uVar10;
  undefined8 local_118;
  undefined8 uStack_110;
  undefined8 local_108;
  undefined8 uStack_100;
  undefined8 local_f8;
  undefined8 uStack_f0;
  undefined8 local_e8;
  undefined8 uStack_e0;
  undefined8 local_d8;
  undefined8 uStack_d0;
  undefined8 local_c8;
  undefined8 uStack_c0;
  undefined8 local_b8;
  undefined8 uStack_b0;
  undefined8 local_a8;
  ulonglong *local_a0;
  code *local_98;
  code *local_90;
  undefined8 local_88;
  ulonglong **local_78;
  ulonglong *local_70;
  undefined8 *local_68;
  undefined8 local_60;
  undefined8 uStack_58;
  undefined8 local_50;
  undefined8 uStack_48;
  undefined8 local_40;
  
  plVar5 = (longlong *)param_1[2];
  if (plVar5 == (longlong *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)param_1 + 0x23) = 1;
    }
    plVar5 = FUN_1400119b0((longlong *)param_1);
    if (plVar5 == (longlong *)0x0) goto LAB_140069978;
  }
  if ((int)param_1[6] != 0) goto LAB_140069978;
  uVar3 = 0;
  uVar10 = 0;
  if (param_2 != (undefined8 *)0x0) {
    uVar10 = *param_1;
    if (*(int *)(param_2 + 1) == 0) {
      uVar10 = (ulonglong)*(byte *)(uVar10 + 0xc4);
    }
    else {
      if (*(char *)(uVar10 + 0xc5) != '\0') {
        FUN_1400117e0((longlong *)param_1);
        goto LAB_140069978;
      }
      uVar6 = FUN_140080e80(uVar10,param_2);
      uVar10 = uVar6 & 0xffffffff;
      if ((int)uVar6 < 0) {
        FUN_1400117e0((longlong *)param_1);
        goto LAB_140069978;
      }
    }
    if ((int)uVar10 == 1) goto LAB_140069978;
  }
  if (param_3 != (byte *)0x0) {
    local_50 = 0;
    local_60 = 0;
    uStack_58 = 0;
    local_40 = 0;
    local_118 = 0;
    uStack_110 = 0;
    local_108 = 0;
    uStack_100 = 0;
    local_f8 = 0;
    uStack_f0 = 0;
    local_e8 = 0;
    uStack_e0 = 0;
    local_d8 = 0;
    uStack_d0 = 0;
    local_c8 = 0;
    uStack_c0 = 0;
    local_b8 = 0;
    uStack_b0 = 0;
    local_a8 = 0;
    local_68 = &local_118;
    uStack_48 = 0x10000;
    local_98 = FUN_140082ec0;
    local_90 = FUN_1400853e0;
    local_88 = 0;
    local_78 = &local_70;
    iVar2 = *(int *)((longlong)param_1 + 0x114) + *(int *)(param_3 + 0x28);
    *(int *)((longlong)param_1 + 0x114) = iVar2;
    local_a0 = param_1;
    local_70 = param_1;
    if (*(int *)(*param_1 + 0x94) < iVar2) {
      FUN_1400117e0((longlong *)param_1);
    }
    else {
      FUN_14007c080((longlong)&local_a0,(longlong)param_3);
      *(int *)((longlong)local_a0 + 0x114) =
           *(int *)((longlong)local_a0 + 0x114) - *(int *)(param_3 + 0x28);
      *(uint *)(param_3 + 4) = *(uint *)(param_3 + 4) | (uint)uStack_48 & 0x8010;
      if ((local_50._4_4_ < 1) && ((int)local_a0[6] < 1)) {
        uVar3 = (int)param_1[7] + 1;
        *(uint *)(param_1 + 7) = uVar3;
        if (param_1[2] != 0) {
          uVar6 = FUN_140074a40(param_1,param_3,(ulonglong)uVar3);
          uVar4 = (uint)uVar6;
          if (uVar4 != uVar3) {
            cVar8 = ((param_3[6] & 0x20) == 0) + 'N';
            uVar6 = param_1[2];
            iVar2 = *(int *)(uVar6 + 0x98);
            lVar7 = (longlong)iVar2;
            if (iVar2 < *(int *)(uVar6 + 0x9c)) {
              *(int *)(uVar6 + 0x98) = iVar2 + 1;
              lVar1 = *(longlong *)(uVar6 + 0x90);
              *(char *)(lVar1 + lVar7 * 0x18) = cVar8;
              *(undefined2 *)(lVar1 + 2 + lVar7 * 0x18) = 0;
              *(uint *)(lVar1 + 4 + lVar7 * 0x18) = uVar4;
              *(uint *)(lVar1 + 8 + lVar7 * 0x18) = uVar3;
              *(undefined4 *)(lVar1 + 0xc + lVar7 * 0x18) = 0;
              *(undefined8 *)(lVar1 + 0x10 + lVar7 * 0x18) = 0;
              *(undefined1 *)(lVar1 + 1 + lVar7 * 0x18) = 0;
            }
            else {
              FUN_1400535b0(uVar6,cVar8,uVar4,uVar3,0);
            }
          }
        }
      }
    }
  }
  iVar2 = (int)plVar5[0x13];
  lVar7 = (longlong)iVar2;
  iVar9 = (int)uVar10;
  if (iVar2 < *(int *)((longlong)plVar5 + 0x9c)) {
    *(int *)(plVar5 + 0x13) = iVar2 + 1;
    lVar1 = plVar5[0x12];
    *(undefined4 *)(lVar1 + lVar7 * 0x18) = 8;
    *(int *)(lVar1 + 4 + lVar7 * 0x18) = iVar9;
    *(uint *)(lVar1 + 8 + lVar7 * 0x18) = uVar3;
    *(undefined4 *)(lVar1 + 0xc + lVar7 * 0x18) = 0;
    *(undefined8 *)(lVar1 + 0x10 + lVar7 * 0x18) = 0;
  }
  else {
    FUN_1400535b0((longlong)plVar5,8,iVar9,uVar3,0);
  }
  uVar3 = 1 << ((byte)uVar10 & 0x1f);
  *(uint *)((longlong)plVar5 + 0xd4) = *(uint *)((longlong)plVar5 + 0xd4) | uVar3;
  if ((iVar9 != 1) &&
     (*(char *)(*(longlong *)(*(longlong *)(*plVar5 + 0x20) + 8 + uVar10 * 0x20) + 0x11) != '\0')) {
    *(uint *)(plVar5 + 0x1b) = *(uint *)(plVar5 + 0x1b) | uVar3;
  }
LAB_140069978:
  if (param_3 != (byte *)0x0) {
    FUN_14004fd70(*param_1,(char *)param_3);
  }
  return;
}

