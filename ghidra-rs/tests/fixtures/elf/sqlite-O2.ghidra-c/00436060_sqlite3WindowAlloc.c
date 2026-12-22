
long sqlite3WindowAlloc(long *param_1,int param_2,int param_3,undefined1 *param_4,int param_5,
                       undefined1 *param_6,char param_7)

{
  byte bVar1;
  long lVar2;
  long lVar3;
  undefined1 uVar4;
  long in_FS_OFFSET;
  long *local_78;
  code *local_70;
  code *pcStack_68;
  undefined1 local_60 [16];
  ulong local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  if (param_2 == 0) {
    uVar4 = 0x59;
  }
  else {
    uVar4 = (undefined1)param_2;
  }
  if (((param_3 == 0x55) && (param_5 == 0x58)) ||
     ((param_3 == 0x56 && ((param_5 == 0x55 || (param_5 == 0x58)))))) {
    sqlite3ErrorMsg(param_1,"unsupported frame specification");
  }
  else {
    lVar2 = sqlite3DbMallocZero(*param_1,0x90);
    if (lVar2 != 0) {
      *(undefined1 *)(lVar2 + 0x20) = uVar4;
      *(char *)(lVar2 + 0x21) = (char)param_3;
      *(char *)(lVar2 + 0x22) = (char)param_5;
      if ((param_7 == '\0') && ((*(byte *)(*param_1 + 0x5c) & 2) != 0)) {
        param_7 = 'B';
      }
      *(char *)(lVar2 + 0x24) = param_7;
      *(bool *)(lVar2 + 0x23) = param_2 == 0;
      local_60._12_2_ = 1;
      local_50 = local_50 & 0xffffffff00000000;
      local_70 = exprNodeIsConstant;
      pcStack_68 = sqlite3SelectWalkFail;
      if (param_6 != (undefined1 *)0x0) {
        walkExpr(&local_78,param_6);
        if (local_60._12_2_ == 0) {
          bVar1 = *(byte *)((long)param_1 + 0x10c);
          if (bVar1 < 2) {
            lVar3 = *param_1;
          }
          else {
            *(undefined1 *)((long)param_1 + 0x10c) = 3;
            local_50 = 0;
            local_60 = (undefined1  [16])0x0;
            local_70 = renameUnmapExprCb;
            pcStack_68 = renameUnmapSelectCb;
            local_78 = param_1;
            walkExpr(&local_78,param_6);
            *(byte *)((long)param_1 + 0x10c) = bVar1;
            lVar3 = *param_1;
          }
          sqlite3ExprDeleteNN(lVar3,param_6);
          param_6 = (undefined1 *)sqlite3DbMallocRawNN(*param_1,0x48);
          if (param_6 != (undefined1 *)0x0) {
            *param_6 = 0x78;
            *(undefined1 (*) [16])(param_6 + 0x31) = (undefined1  [16])0x0;
            *(undefined1 (*) [16])(param_6 + 0x21) = (undefined1  [16])0x0;
            *(undefined8 *)(param_6 + 0x40) = 0;
            *(undefined2 *)(param_6 + 0x32) = 0xffff;
            *(undefined4 *)(param_6 + 0x28) = 1;
            *(undefined1 (*) [16])(param_6 + 1) = (undefined1  [16])0x0;
            *(undefined1 (*) [16])(param_6 + 0x11) = (undefined1  [16])0x0;
          }
        }
      }
      pcStack_68 = sqlite3SelectWalkFail;
      local_70 = exprNodeIsConstant;
      *(undefined1 **)(lVar2 + 0x30) = param_6;
      local_60._12_2_ = 1;
      local_50 = local_50 & 0xffffffff00000000;
      if (param_4 != (undefined1 *)0x0) {
        walkExpr(&local_78,param_4);
        if (local_60._12_2_ == 0) {
          bVar1 = *(byte *)((long)param_1 + 0x10c);
          if (bVar1 < 2) {
            lVar3 = *param_1;
          }
          else {
            *(undefined1 *)((long)param_1 + 0x10c) = 3;
            local_50 = 0;
            local_60 = (undefined1  [16])0x0;
            local_70 = renameUnmapExprCb;
            pcStack_68 = renameUnmapSelectCb;
            local_78 = param_1;
            walkExpr(&local_78,param_4);
            *(byte *)((long)param_1 + 0x10c) = bVar1;
            lVar3 = *param_1;
          }
          sqlite3ExprDeleteNN(lVar3,param_4);
          param_4 = (undefined1 *)sqlite3DbMallocRawNN(*param_1,0x48);
          if (param_4 != (undefined1 *)0x0) {
            *param_4 = 0x78;
            *(undefined1 (*) [16])(param_4 + 0x31) = (undefined1  [16])0x0;
            *(undefined1 (*) [16])(param_4 + 1) = (undefined1  [16])0x0;
            *(undefined8 *)(param_4 + 0x40) = 0;
            *(undefined1 (*) [16])(param_4 + 0x11) = (undefined1  [16])0x0;
            *(undefined1 (*) [16])(param_4 + 0x21) = (undefined1  [16])0x0;
            *(undefined2 *)(param_4 + 0x32) = 0xffff;
            *(undefined4 *)(param_4 + 0x28) = 1;
          }
        }
      }
      *(undefined1 **)(lVar2 + 0x28) = param_4;
      goto LAB_004362ac;
    }
  }
  lVar2 = *param_1;
  if (param_6 != (undefined1 *)0x0) {
    sqlite3ExprDeleteNN(lVar2,param_6);
    lVar2 = *param_1;
  }
  if (param_4 != (undefined1 *)0x0) {
    sqlite3ExprDeleteNN(lVar2,param_4);
  }
  lVar2 = 0;
LAB_004362ac:
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return lVar2;
}

