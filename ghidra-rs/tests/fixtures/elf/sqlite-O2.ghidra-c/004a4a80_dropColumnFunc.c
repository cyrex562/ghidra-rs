
void dropColumnFunc(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  short sVar1;
  long lVar2;
  undefined8 uVar3;
  code *pcVar4;
  int iVar5;
  int iVar6;
  long lVar7;
  undefined8 uVar8;
  long *plVar9;
  char *pcVar10;
  long lVar11;
  long in_FS_OFFSET;
  undefined1 local_1d8 [312];
  long local_a0;
  long *local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  lVar2 = *(long *)(*param_1 + 0x28);
  iVar5 = sqlite3VdbeIntValue(*param_3);
  lVar11 = param_3[1];
  lVar7 = 0;
  if (lVar11 != 0) {
    if (((~*(ushort *)(lVar11 + 8) & 0x202) == 0) && (*(char *)(lVar11 + 10) == '\x01')) {
      lVar7 = *(long *)(lVar11 + 0x10);
    }
    else if ((*(ushort *)(lVar11 + 8) & 1) == 0) {
      lVar7 = valueToText(lVar11,1);
    }
    else {
      lVar7 = 0;
    }
  }
  iVar6 = sqlite3VdbeIntValue(param_3[2]);
  uVar3 = *(undefined8 *)(lVar2 + 0x1f0);
  uVar8 = *(undefined8 *)((long)iVar5 * 0x20 + *(long *)(lVar2 + 0x20));
  *(undefined8 *)(lVar2 + 0x1f0) = 0;
  iVar5 = renameParseSql(local_1d8,uVar8,lVar2,lVar7,iVar5 == 1);
  if (iVar5 == 0) {
    if (((local_a0 != 0) && (sVar1 = *(short *)(local_a0 + 0x36), sVar1 != 1)) && (iVar6 < sVar1)) {
      lVar11 = *(long *)(*(long *)(local_a0 + 8) + (long)iVar6 * 0x10);
      plVar9 = local_50;
      if (lVar11 == 0) {
        plVar9 = (long *)0x0;
      }
      else {
        for (; (plVar9 != (long *)0x0 && (lVar11 != *plVar9)); plVar9 = (long *)plVar9[3]) {
        }
      }
      if (iVar6 < sVar1 + -1) {
        lVar11 = *(long *)(*(long *)(local_a0 + 8) + 0x10 + (long)iVar6 * 0x10);
        if (lVar11 != 0) {
          for (; local_50 != (long *)0x0; local_50 = (long *)local_50[3]) {
            if (lVar11 == *local_50) {
              lVar11 = local_50[1];
              pcVar10 = (char *)plVar9[1];
              goto LAB_004a4bf9;
            }
          }
        }
                    /* WARNING: Does not return */
        pcVar4 = (code *)invalidInstructionException();
        (*pcVar4)();
      }
      pcVar10 = (char *)plVar9[1];
      lVar11 = *(int *)(local_a0 + 0x40) + lVar7;
      if ((*pcVar10 != ',') && (*pcVar10 != '\0')) {
        do {
          pcVar10 = pcVar10 + -1;
          plVar9[1] = (long)pcVar10;
          if (*pcVar10 == '\0') break;
        } while (*pcVar10 != ',');
      }
LAB_004a4bf9:
      uVar8 = sqlite3MPrintf(lVar2,"%.*s%s",(long)pcVar10 - lVar7,lVar7,lVar11);
      setResultStrOrError(param_1,uVar8,0xffffffff,1,0xffffffffffffffff);
      sqlite3_free(uVar8);
      renameParseCleanup(local_1d8);
      *(undefined8 *)(lVar2 + 0x1f0) = uVar3;
      goto LAB_004a4c94;
    }
    sqlite3_log(0xb,"%s at line %d of [%.10s]","database corruption",0x1adcf,
                "bd41822c7424d393a30e92ff6cb254d25c26769889c1499a18a0b9339f5d6c8a");
    renameParseCleanup(local_1d8);
    iVar5 = 0xb;
  }
  else {
    renameParseCleanup(local_1d8);
  }
  *(undefined8 *)(lVar2 + 0x1f0) = uVar3;
  sqlite3_result_error_code(param_1,iVar5);
LAB_004a4c94:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

