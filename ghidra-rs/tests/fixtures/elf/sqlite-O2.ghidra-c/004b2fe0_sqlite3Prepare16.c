
undefined8
sqlite3Prepare16(long param_1,long param_2,int param_3,undefined4 param_4,undefined8 *param_5,
                long *param_6)

{
  byte *pbVar1;
  byte bVar2;
  int iVar3;
  byte *pbVar4;
  byte *pbVar5;
  undefined8 uVar6;
  int iVar7;
  char *pcVar8;
  long *plVar9;
  byte *pbVar10;
  long in_FS_OFFSET;
  bool bVar11;
  byte *pbStack_60;
  long local_48;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  *param_5 = 0;
  local_48 = 0;
  bVar2 = sqlite3SafetyCheckOk();
  if (((bVar2 ^ 1) & 1) == 0 && param_2 != 0) {
    iVar7 = param_3;
    if ((-1 < param_3) && (param_3 != 0)) {
      pcVar8 = (char *)(param_2 + 1);
      iVar7 = 0;
      do {
        if ((pcVar8[-1] == '\0') && (*pcVar8 == '\0')) break;
        iVar7 = iVar7 + 2;
        pcVar8 = pcVar8 + 2;
      } while (iVar7 < param_3);
    }
    iVar3 = 0;
    pbStack_60 = (byte *)0x4b307b;
    pbVar4 = (byte *)sqlite3Utf16to8_constprop_0(param_1,param_2,iVar7);
    bVar11 = false;
    if (pbVar4 != (byte *)0x0) {
      plVar9 = &local_48;
      iVar3 = sqlite3LockAndPrepare(param_1,pbVar4,0xffffffff,param_4,0);
      if ((param_6 != (long *)0x0) && (local_48 != 0)) {
        iVar7 = (int)local_48 - (int)pbVar4;
        plVar9 = (long *)(ulong)*pbVar4;
        pbVar10 = pbVar4 + iVar7;
        if (iVar7 < 0) {
          pbVar10 = &DAT_ffffffffffffffff;
        }
        if (pbVar4 < pbVar10) {
          pbStack_60 = (byte *)(param_2 + 1);
          iVar7 = 0;
          pbVar5 = pbVar4;
          if (*pbVar4 != 0) {
            while( true ) {
              pbVar1 = pbVar5 + 1;
              bVar2 = pbVar5[1];
              pbVar5 = pbVar1;
              if (0xbf < (byte)plVar9) {
                while ((bVar2 & 0xc0) == 0x80) {
                  bVar2 = pbVar5[1];
                  pbVar5 = pbVar5 + 1;
                }
              }
              if ((bVar2 == 0) || (plVar9 = (long *)(ulong)bVar2, pbVar10 <= pbVar5)) break;
              iVar7 = iVar7 + 1;
            }
            plVar9 = (long *)0x0;
            while( true ) {
              pbVar10 = pbStack_60 + 2;
              if ((*pbStack_60 - 0xd8 < 4) &&
                 (pbVar10 = pbStack_60 + 4, 3 < (byte)(pbStack_60[2] + 0x24))) {
                pbVar10 = pbStack_60 + 2;
              }
              pbStack_60 = pbVar10;
              if ((int)plVar9 == iVar7) break;
              plVar9 = (long *)(ulong)((int)plVar9 + 1);
            }
            pbStack_60 = pbStack_60 + -param_2;
            param_2 = param_2 + ((int)pbStack_60 + -1);
          }
        }
        *param_6 = param_2;
      }
      sqlite3DbFreeNN(param_1,pbVar4,plVar9,pbStack_60);
      bVar11 = iVar3 != 0;
    }
    if ((*(char *)(param_1 + 99) != '\0') || (uVar6 = 0, bVar11)) {
      if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
        uVar6 = apiHandleError(param_1,iVar3);
        return uVar6;
      }
      goto LAB_004b325d;
    }
  }
  else {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x20819,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    uVar6 = 0x15;
  }
  if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
    return uVar6;
  }
LAB_004b325d:
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

