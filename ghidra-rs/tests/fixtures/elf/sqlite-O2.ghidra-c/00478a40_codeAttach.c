
void codeAttach(long *param_1,int param_2,char *param_3,char *param_4,char *param_5,char *param_6,
               char *param_7)

{
  long lVar1;
  int iVar2;
  char *extraout_RDX;
  char *extraout_RDX_00;
  char *extraout_RDX_01;
  char *extraout_RDX_02;
  char *extraout_RDX_03;
  undefined8 uVar3;
  char *extraout_RDX_04;
  char *pcVar4;
  char *extraout_RDX_05;
  char *extraout_RDX_06;
  char *extraout_RDX_07;
  long in_FS_OFFSET;
  char *pcStack_a0;
  long local_98;
  long *local_78;
  undefined1 local_70 [16];
  undefined1 local_60 [16];
  undefined1 local_50 [16];
  long local_40;
  
  lVar1 = *param_1;
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  pcVar4 = param_3;
  if ((int)param_1[6] == 0) {
    local_70 = (undefined1  [16])0x0;
    local_60 = (undefined1  [16])0x0;
    local_50 = (undefined1  [16])0x0;
    local_78 = param_1;
    if (param_5 != (char *)0x0) {
      if (*param_5 == ';') {
        *param_5 = 't';
        goto LAB_00478b05;
      }
      iVar2 = sqlite3ResolveExprNames(&local_78,param_5);
      if (iVar2 == 0) goto LAB_00478b05;
      sqlite3ExprDeleteNN(lVar1,param_5);
      pcVar4 = extraout_RDX_03;
      goto LAB_00478a86;
    }
LAB_00478b05:
    if (param_6 != (char *)0x0) {
      if (*param_6 == ';') {
        *param_6 = 't';
        goto LAB_00478bb5;
      }
      iVar2 = sqlite3ResolveExprNames(&local_78,param_6);
      if (iVar2 == 0) goto LAB_00478bb5;
      pcVar4 = extraout_RDX_01;
      if (param_5 != (char *)0x0) {
        sqlite3ExprDeleteNN(lVar1,param_5);
        pcVar4 = extraout_RDX_02;
      }
      goto LAB_00478a8b;
    }
LAB_00478bb5:
    if (param_7 == (char *)0x0) {
LAB_00478bc6:
      if (param_4 != (char *)0x0) {
        uVar3 = 0;
        if (*param_4 == 't') {
          uVar3 = *(undefined8 *)(param_4 + 8);
        }
        iVar2 = sqlite3AuthCheck(param_1,param_2,uVar3,0,0);
        pcVar4 = extraout_RDX_04;
        if (iVar2 != 0) goto LAB_00478a76;
      }
      local_98 = param_1[2];
      if (local_98 == 0) {
        if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        pcStack_a0 = (char *)0x478d88;
        local_98 = sqlite3VdbeCreate(param_1);
        if ((int)param_1[5] < 4) {
          iVar2 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = (int)param_1[7] + 4;
        }
        else {
          iVar2 = *(int *)((long)param_1 + 0x2c);
          param_1[5] = CONCAT44((int)((ulong)param_1[5] >> 0x20) + 4,(int)param_1[5] + -4);
        }
        pcVar4 = (char *)0x0;
        if (param_1[2] != 0) goto LAB_00478c3c;
      }
      else {
        if ((int)param_1[5] < 4) {
          iVar2 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = (int)param_1[7] + 4;
        }
        else {
          iVar2 = *(int *)((long)param_1 + 0x2c);
          param_1[5] = CONCAT44((int)((ulong)param_1[5] >> 0x20) + 4,(int)param_1[5] + -4);
        }
LAB_00478c3c:
        pcStack_a0 = (char *)0x478c59;
        sqlite3ExprCode_part_0(param_1,param_5,iVar2);
        pcVar4 = (char *)(ulong)(iVar2 + 1);
        if (param_1[2] != 0) {
          pcStack_a0 = (char *)0x478c79;
          sqlite3ExprCode_part_0(param_1,param_6,pcVar4);
          pcVar4 = (char *)(ulong)(iVar2 + 2);
          if (param_1[2] != 0) {
            pcStack_a0 = (char *)0x478c99;
            sqlite3ExprCode_part_0(param_1,param_7,pcVar4);
            pcVar4 = extraout_RDX_05;
          }
        }
      }
      if (local_98 != 0) {
        sqlite3VdbeAddFunctionCall_isra_0
                  (param_1,0,(iVar2 + 3) - (int)*param_3,iVar2 + 3,(int)*param_3,param_3,0);
        sqlite3VdbeAddOp3(local_98,0xa4,param_2 == 0x18,0,0);
        pcVar4 = pcStack_a0;
      }
      goto LAB_00478a76;
    }
    if (*param_7 == ';') {
      *param_7 = 't';
      goto LAB_00478bc6;
    }
    iVar2 = sqlite3ResolveExprNames(&local_78,param_7);
    if (iVar2 == 0) goto LAB_00478bc6;
    if (param_5 == (char *)0x0) {
      pcVar4 = extraout_RDX_06;
      if (param_6 == (char *)0x0) goto LAB_00478a9b;
      goto LAB_00478a8b;
    }
    sqlite3ExprDeleteNN(lVar1,param_5);
    pcVar4 = extraout_RDX_07;
    if (param_6 != (char *)0x0) goto LAB_00478a8b;
  }
  else {
LAB_00478a76:
    if (param_5 != (char *)0x0) {
      sqlite3ExprDeleteNN(lVar1,param_5,pcVar4);
      pcVar4 = extraout_RDX;
    }
LAB_00478a86:
    if (param_6 != (char *)0x0) {
LAB_00478a8b:
      sqlite3ExprDeleteNN(lVar1,param_6,pcVar4);
      pcVar4 = extraout_RDX_00;
    }
    if (param_7 == (char *)0x0) goto LAB_00478aa6;
  }
LAB_00478a9b:
  sqlite3ExprDeleteNN(lVar1,param_7,pcVar4);
LAB_00478aa6:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return;
}

