
void updateFromSelect_isra_0
               (undefined8 *param_1,undefined4 param_2,long param_3,int *param_4,long param_5,
               long param_6)

{
  int *piVar1;
  short sVar2;
  undefined8 uVar3;
  long lVar4;
  long lVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  char cVar8;
  int iVar9;
  long lVar10;
  long lVar11;
  long in_FS_OFFSET;
  long local_78;
  char local_68 [4];
  undefined4 local_64;
  uint local_60;
  undefined8 local_5c;
  undefined8 local_50;
  long local_40;
  
  lVar11 = *(long *)(param_5 + 0x28);
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  uVar3 = *param_1;
  lVar4 = sqlite3SrcListDup(uVar3,param_5,0);
  local_78 = param_6;
  if (param_6 != 0) {
    local_78 = exprDup(uVar3,param_6,0,0);
  }
  if (lVar4 != 0) {
    *(byte *)(lVar4 + 0x46) = *(byte *)(lVar4 + 0x46) | 1;
    *(undefined4 *)(lVar4 + 0x48) = 0xffffffff;
    piVar1 = (int *)(*(long *)(lVar4 + 0x28) + 0x2c);
    *piVar1 = *piVar1 + -1;
    *(undefined8 *)(lVar4 + 0x28) = 0;
  }
  if (param_3 == 0) {
    if (*(char *)(lVar11 + 0x3f) == '\x02') {
      uVar6 = 0;
      if (0 < *(short *)(lVar11 + 0x36)) {
        iVar9 = 0;
        do {
          lVar10 = sqlite3PExpr(param_1,0x4b,0,0);
          if (lVar10 != 0) {
            *(short *)(lVar10 + 0x30) = (short)iVar9 + 1;
          }
          iVar9 = iVar9 + 1;
          uVar6 = sqlite3ExprListAppend(param_1,uVar6,lVar10);
        } while (iVar9 < *(short *)(lVar11 + 0x36));
      }
      cVar8 = '\x0e';
    }
    else {
      cVar8 = (*(char *)(lVar11 + 0x3f) != '\x01') + '\x0e';
      uVar6 = sqlite3PExpr(param_1,0x4b,0,0);
      uVar6 = sqlite3ExprListAppendNew(*param_1,uVar6);
    }
  }
  else {
    if (*(short *)(param_3 + 0x5e) == 0) {
      uVar6 = 0;
    }
    else {
      lVar10 = 0;
      uVar6 = 0;
      do {
        sVar2 = *(short *)(*(long *)(param_3 + 8) + lVar10 * 2);
        lVar5 = sqlite3PExpr(param_1,0x4b,0,0);
        if (lVar5 != 0) {
          *(short *)(lVar5 + 0x30) = sVar2 + 1;
        }
        lVar10 = lVar10 + 1;
        uVar6 = sqlite3ExprListAppend(param_1,uVar6,lVar5);
      } while ((int)lVar10 < (int)(uint)*(ushort *)(param_3 + 0x5e));
    }
    cVar8 = (*(char *)(lVar11 + 0x3f) != '\x01') + '\x0e';
  }
  if ((param_4 != (int *)0x0) && (0 < *param_4)) {
    lVar11 = 0;
    do {
      uVar7 = 0;
      if (*(long *)(param_4 + lVar11 * 6 + 2) != 0) {
        uVar7 = exprDup(uVar3,*(long *)(param_4 + lVar11 * 6 + 2),0,0);
      }
      lVar11 = lVar11 + 1;
      uVar6 = sqlite3ExprListAppend(param_1,uVar6,uVar7);
    } while ((int)lVar11 < *param_4);
  }
  lVar11 = sqlite3SelectNew(param_1,uVar6,lVar4,local_78,0,0,0,0x820000,0);
  local_68[0] = cVar8;
  local_64 = param_2;
  if (lVar11 == 0) {
    local_50 = 0;
    local_5c = 0;
    if (param_3 == 0) {
      local_60 = 0xffffffff;
      sqlite3Select(param_1,0,local_68);
    }
    else {
      local_60 = (uint)*(ushort *)(param_3 + 0x5e);
      sqlite3Select(param_1,0,local_68);
    }
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      return;
    }
  }
  else {
    *(uint *)(lVar11 + 4) = *(uint *)(lVar11 + 4) | 0x8000000;
    local_50 = 0;
    local_5c = 0;
    if (param_3 == 0) {
      local_60 = 0xffffffff;
      sqlite3Select(param_1,lVar11,local_68);
    }
    else {
      local_60 = (uint)*(ushort *)(param_3 + 0x5e);
      sqlite3Select(param_1,lVar11,local_68);
    }
    if (local_40 == *(long *)(in_FS_OFFSET + 0x28)) {
      clearSelect(uVar3,lVar11,1);
      return;
    }
  }
                    /* WARNING: Subroutine does not return */
  __stack_chk_fail();
}

