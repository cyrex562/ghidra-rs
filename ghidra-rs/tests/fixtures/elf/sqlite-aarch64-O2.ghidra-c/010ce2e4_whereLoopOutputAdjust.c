
void whereLoopOutputAdjust(long param_1,ulong *param_2,short param_3)

{
  bool bVar1;
  ulong uVar2;
  ulong uVar3;
  ushort uVar4;
  int iVar5;
  byte bVar6;
  uint uVar7;
  long lVar8;
  long *plVar9;
  int iVar10;
  uint uVar11;
  long *plVar12;
  int local_64;
  
  if (*(int *)(param_1 + 0x14) < 1) {
    uVar11 = 0;
  }
  else {
    uVar2 = *param_2;
    uVar3 = param_2[1];
    plVar12 = *(long **)(param_1 + 0x20);
    uVar11 = 0;
    iVar10 = *(int *)(param_1 + 0x14);
    do {
      if ((*(ushort *)((long)plVar12 + 0x12) >> 1 & 1) != 0) break;
      if (((param_2[1] & plVar12[6]) != 0) && ((plVar12[6] & ~(uVar3 | uVar2)) == 0)) {
        if ((ulong)*(ushort *)((long)param_2 + 0x2c) != 0) {
          lVar8 = (ulong)*(ushort *)((long)param_2 + 0x2c) << 3;
          do {
            plVar9 = *(long **)((param_2[7] - 8) + lVar8);
            if ((plVar9 != (long *)0x0) &&
               ((plVar9 == plVar12 ||
                ((-1 < (int)*(uint *)(plVar9 + 3) &&
                 ((long *)(*(long *)(param_1 + 0x20) + (ulong)*(uint *)(plVar9 + 3) * 0x38) ==
                  plVar12)))))) goto LAB_010ce348;
            lVar8 = lVar8 + -8;
          } while (lVar8 != 0);
        }
        if ((short)plVar12[2] < 1) {
          *(short *)((long)param_2 + 0x16) = *(short *)((long)param_2 + 0x16) + (short)plVar12[2];
        }
        else {
          uVar4 = *(ushort *)((long)plVar12 + 0x14);
          *(short *)((long)param_2 + 0x16) = *(short *)((long)param_2 + 0x16) + -1;
          if ((uVar4 & 0x82) != 0) {
            local_64 = 0;
            bVar6 = sqlite3ExprIsInteger(*(undefined8 *)(*plVar12 + 0x18),&local_64);
            uVar7 = 10;
            if ((bVar6 & local_64 + 1U < 3) == 0) {
              uVar7 = 0x14;
            }
            if (uVar11 < uVar7) {
              *(ushort *)((long)plVar12 + 0x12) = *(ushort *)((long)plVar12 + 0x12) | 0x2000;
              uVar11 = uVar7;
            }
          }
        }
      }
LAB_010ce348:
      iVar5 = iVar10 + -1;
      plVar12 = plVar12 + 7;
      bVar1 = 0 < iVar10;
      iVar10 = iVar5;
    } while (iVar5 != 0 && bVar1);
  }
  if ((int)((int)param_3 - uVar11) < (int)*(short *)((long)param_2 + 0x16)) {
    *(short *)((long)param_2 + 0x16) = (short)((int)param_3 - uVar11);
  }
  return;
}

