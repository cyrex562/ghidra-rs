
void whereLoopOutputAdjust_isra_0(uint param_1,long *param_2,ulong *param_3,short param_4)

{
  ushort uVar1;
  ushort uVar2;
  long *plVar3;
  ulong uVar4;
  ulong uVar5;
  int iVar6;
  int iVar7;
  long lVar8;
  long *plVar9;
  int iVar10;
  ulong uVar11;
  short sVar12;
  int iVar13;
  long in_FS_OFFSET;
  int local_34;
  long local_30;
  
  local_30 = *(long *)(in_FS_OFFSET + 0x28);
  if ((int)param_1 < 1) {
    iVar10 = 0;
    sVar12 = 0;
  }
  else {
    uVar4 = *param_3;
    uVar5 = param_3[1];
    iVar13 = 0;
    plVar9 = param_2;
    do {
      uVar1 = *(ushort *)((long)plVar9 + 0x12);
      sVar12 = (short)iVar13;
      iVar10 = (int)sVar12;
      if ((uVar1 & 2) != 0) break;
      if (((plVar9[6] & uVar5) != 0) && ((~(uVar4 | uVar5) & plVar9[6]) == 0)) {
        uVar2 = *(ushort *)((long)param_3 + 0x2c);
        if (uVar2 != 0) {
          uVar11 = (ulong)(uVar2 - 1);
          lVar8 = uVar2 - uVar11;
          do {
            plVar3 = *(long **)(param_3[7] + lVar8 * 8 + -8 + uVar11 * 8);
            if ((plVar3 != (long *)0x0) &&
               ((plVar3 == plVar9 ||
                ((-1 < (int)plVar3[3] && (plVar9 == param_2 + (long)(int)plVar3[3] * 7))))))
            goto LAB_0040a7e0;
            uVar11 = uVar11 - 1;
          } while ((int)uVar11 != -1);
        }
        if ((short)plVar9[2] < 1) {
          *(short *)((long)param_3 + 0x16) = (short)plVar9[2] + *(short *)((long)param_3 + 0x16);
        }
        else {
          *(short *)((long)param_3 + 0x16) = *(short *)((long)param_3 + 0x16) + -1;
          if ((*(byte *)((long)plVar9 + 0x14) & 0x82) != 0) {
            local_34 = 0;
            iVar6 = sqlite3ExprIsInteger(*(undefined8 *)(*plVar9 + 0x18),&local_34);
            iVar7 = 0x14;
            if (iVar6 != 0) {
              iVar7 = (-(uint)(local_34 + 1U < 3) & 0xfffffff6) + 0x14;
            }
            if (iVar10 < iVar7) {
              *(ushort *)((long)plVar9 + 0x12) = uVar1 | 0x2000;
              iVar10 = iVar7;
              iVar13 = iVar7;
            }
          }
        }
      }
LAB_0040a7e0:
      sVar12 = (short)iVar13;
      plVar9 = plVar9 + 7;
    } while (plVar9 != param_2 + (ulong)param_1 * 7);
  }
  if (param_4 - iVar10 < (int)*(short *)((long)param_3 + 0x16)) {
    *(short *)((long)param_3 + 0x16) = param_4 - sVar12;
  }
  if (local_30 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

