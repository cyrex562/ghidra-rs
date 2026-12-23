
ulong vdbeMergeEngineStep(int *param_1,uint *param_2)

{
  long lVar1;
  uint uVar2;
  int iVar3;
  ulong uVar4;
  long lVar5;
  long lVar6;
  uint uVar7;
  ulong uVar8;
  undefined4 local_54;
  
  lVar1 = *(long *)(param_1 + 2);
  uVar2 = *(uint *)(*(long *)(param_1 + 4) + 4);
  uVar4 = vdbePmaReaderNext(*(long *)(param_1 + 6) + (long)(int)uVar2 * 0x50);
  if ((int)uVar4 == 0) {
    local_54 = 0;
    lVar5 = *(long *)(param_1 + 6);
    if ((int)(*param_1 + uVar2) < 2) {
      lVar6 = *(long *)(param_1 + 4);
    }
    else {
      uVar4 = lVar5 + (long)(int)(uVar2 | 1) * 0x50;
      uVar7 = *param_1 + uVar2 >> 1;
      uVar8 = lVar5 + (ulong)(uVar2 & 0xfffe) * 0x50;
LAB_0107b8c4:
      do {
        if (*(long *)(uVar8 + 0x18) != 0) {
          if (((*(long *)(uVar4 + 0x18) == 0) ||
              (iVar3 = (**(code **)(lVar1 + 0x40))
                                 (lVar1,&local_54,*(undefined8 *)(uVar8 + 0x28),
                                  *(undefined4 *)(uVar8 + 0x14),*(undefined8 *)(uVar4 + 0x28),
                                  *(undefined4 *)(uVar4 + 0x14)), iVar3 < 0)) ||
             ((iVar3 == 0 && (uVar8 < uVar4)))) {
            lVar6 = *(long *)(param_1 + 4);
            lVar5 = *(long *)(param_1 + 6);
            uVar4 = lVar5 + (long)*(int *)(lVar6 + (ulong)(uVar7 ^ 1) * 4) * 0x50;
            *(int *)(lVar6 + (ulong)uVar7 * 4) = (int)(uVar8 - lVar5 >> 4) * -0x33333333;
            local_54 = 0;
            uVar7 = uVar7 >> 1;
            if (uVar7 == 0) break;
            goto LAB_0107b8c4;
          }
          if (*(long *)(uVar8 + 0x18) != 0) {
            local_54 = 0;
          }
        }
        lVar6 = *(long *)(param_1 + 4);
        lVar5 = *(long *)(param_1 + 6);
        uVar8 = lVar5 + (long)*(int *)(lVar6 + (ulong)(uVar7 ^ 1) * 4) * 0x50;
        *(int *)(lVar6 + (ulong)uVar7 * 4) = (int)(uVar4 - lVar5 >> 4) * -0x33333333;
        uVar7 = uVar7 >> 1;
      } while (uVar7 != 0);
    }
    uVar4 = (ulong)*(byte *)(*(long *)(lVar1 + 0x18) + 0x13);
    *param_2 = (uint)(*(long *)(lVar5 + (long)*(int *)(lVar6 + 4) * 0x50 + 0x18) == 0);
  }
  return uVar4;
}

