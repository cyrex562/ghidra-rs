
void FUN_1400a7530(longlong param_1,ulonglong *param_2,short param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  longlong *plVar3;
  bool bVar4;
  ulonglong uVar5;
  undefined8 uVar6;
  uint uVar7;
  uint uVar8;
  longlong *plVar9;
  int iVar10;
  int iVar11;
  int local_44;
  
  if (*(int *)(param_1 + 0x14) < 1) {
    uVar8 = 0;
  }
  else {
    uVar1 = param_2[1];
    uVar2 = *param_2;
    plVar9 = *(longlong **)(param_1 + 0x20);
    uVar8 = 0;
    iVar11 = *(int *)(param_1 + 0x14);
    do {
      if ((*(byte *)((longlong)plVar9 + 0x12) & 2) != 0) break;
      if (((param_2[1] & plVar9[6]) != 0) && ((plVar9[6] & ~(uVar1 | uVar2)) == 0)) {
        uVar5 = (ulonglong)*(ushort *)((longlong)param_2 + 0x2c);
        if (uVar5 != 0) {
          do {
            plVar3 = *(longlong **)((param_2[7] - 8) + uVar5 * 8);
            if ((plVar3 != (longlong *)0x0) &&
               ((plVar3 == plVar9 ||
                ((-1 < (longlong)(int)plVar3[3] &&
                 ((longlong *)((longlong)(int)plVar3[3] * 0x38 + *(longlong *)(param_1 + 0x20)) ==
                  plVar9)))))) goto LAB_1400a7580;
            uVar5 = uVar5 - 1;
          } while (uVar5 != 0);
        }
        if ((short)plVar9[2] < 1) {
          *(short *)((longlong)param_2 + 0x16) =
               *(short *)((longlong)param_2 + 0x16) + (short)plVar9[2];
        }
        else {
          *(short *)((longlong)param_2 + 0x16) = *(short *)((longlong)param_2 + 0x16) + -1;
          if ((*(byte *)((longlong)plVar9 + 0x14) & 0x82) != 0) {
            local_44 = 0;
            uVar6 = FUN_140089ee0(*(char **)(*plVar9 + 0x18),&local_44);
            uVar7 = 0x14;
            if (local_44 + 1U < 3) {
              uVar7 = 10;
            }
            if ((int)uVar6 == 0) {
              uVar7 = 0x14;
            }
            if (uVar8 < uVar7) {
              *(byte *)((longlong)plVar9 + 0x13) = *(byte *)((longlong)plVar9 + 0x13) | 0x20;
              uVar8 = uVar7;
            }
          }
        }
      }
LAB_1400a7580:
      plVar9 = plVar9 + 7;
      iVar10 = iVar11 + -1;
      bVar4 = 0 < iVar11;
      iVar11 = iVar10;
    } while (iVar10 != 0 && bVar4);
  }
  if ((int)((int)param_3 - uVar8) < (int)*(short *)((longlong)param_2 + 0x16)) {
    *(short *)((longlong)param_2 + 0x16) = (short)((int)param_3 - uVar8);
  }
  return;
}

