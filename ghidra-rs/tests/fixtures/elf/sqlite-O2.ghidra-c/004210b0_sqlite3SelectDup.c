
undefined8 sqlite3SelectDup(long param_1,undefined1 *param_2,undefined4 param_3)

{
  undefined1 uVar1;
  uint uVar2;
  char cVar3;
  undefined1 *puVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  long lVar7;
  undefined1 *puVar8;
  long *plVar9;
  long lVar10;
  long in_FS_OFFSET;
  undefined8 *local_a0;
  undefined8 local_80;
  long local_78;
  code *local_70;
  code *pcStack_68;
  undefined8 local_60;
  undefined1 *local_50;
  long local_40;
  
  local_40 = *(long *)(in_FS_OFFSET + 0x28);
  local_80 = 0;
  if (param_2 == (undefined1 *)0x0) {
    local_80 = 0;
  }
  else {
    local_a0 = &local_80;
    puVar8 = (undefined1 *)0x0;
    do {
      puVar4 = (undefined1 *)sqlite3DbMallocRawNN(param_1,0x80);
      if (puVar4 == (undefined1 *)0x0) break;
      uVar5 = sqlite3ExprListDup(param_1,*(undefined8 *)(param_2 + 0x20),param_3);
      uVar6 = *(undefined8 *)(param_2 + 0x28);
      *(undefined8 *)(puVar4 + 0x20) = uVar5;
      uVar6 = sqlite3SrcListDup(param_1,uVar6,param_3);
      lVar10 = *(long *)(param_2 + 0x30);
      *(undefined8 *)(puVar4 + 0x28) = uVar6;
      uVar6 = 0;
      if (lVar10 != 0) {
        uVar6 = exprDup(param_1,lVar10,param_3,0);
      }
      *(undefined8 *)(puVar4 + 0x30) = uVar6;
      uVar6 = sqlite3ExprListDup(param_1,*(undefined8 *)(param_2 + 0x38),param_3);
      lVar10 = *(long *)(param_2 + 0x40);
      *(undefined8 *)(puVar4 + 0x38) = uVar6;
      uVar6 = 0;
      if (lVar10 != 0) {
        uVar6 = exprDup(param_1,lVar10,param_3,0);
      }
      *(undefined8 *)(puVar4 + 0x40) = uVar6;
      uVar6 = sqlite3ExprListDup(param_1,*(undefined8 *)(param_2 + 0x48),param_3);
      *(undefined8 *)(puVar4 + 0x48) = uVar6;
      uVar1 = *param_2;
      *(undefined1 **)(puVar4 + 0x58) = puVar8;
      *puVar4 = uVar1;
      lVar10 = *(long *)(param_2 + 0x60);
      *(undefined8 *)(puVar4 + 0x50) = 0;
      uVar6 = 0;
      if (lVar10 != 0) {
        uVar6 = exprDup(param_1,lVar10,param_3,0);
      }
      *(undefined8 *)(puVar4 + 8) = 0;
      uVar2 = *(uint *)(param_2 + 4);
      *(undefined8 *)(puVar4 + 0x60) = uVar6;
      uVar6 = *(undefined8 *)(param_2 + 0x68);
      *(uint *)(puVar4 + 4) = uVar2 & 0xffffffdf;
      *(undefined8 *)(puVar4 + 0x14) = 0xffffffffffffffff;
      *(undefined2 *)(puVar4 + 2) = *(undefined2 *)(param_2 + 2);
      uVar6 = sqlite3WithDup(param_1,uVar6);
      lVar10 = *(long *)(param_2 + 0x78);
      *(undefined8 *)(puVar4 + 0x70) = 0;
      *(undefined8 *)(puVar4 + 0x68) = uVar6;
      local_78 = 0;
      if (lVar10 != 0) {
        plVar9 = &local_78;
        do {
          lVar7 = sqlite3WindowDup(param_1,0,lVar10);
          *plVar9 = lVar7;
          if (lVar7 == 0) break;
          lVar10 = *(long *)(lVar10 + 0x40);
          plVar9 = (long *)(lVar7 + 0x40);
        } while (lVar10 != 0);
      }
      *(long *)(puVar4 + 0x78) = local_78;
      cVar3 = *(char *)(param_1 + 99);
      if (*(long *)(param_2 + 0x70) != 0) {
        if (cVar3 == '\0') {
          local_60 = 0;
          local_78 = 0;
          local_70 = gatherSelectWindowsCallback;
          pcStack_68 = gatherSelectWindowsSelectCallback;
          local_50 = puVar4;
          sqlite3WalkSelect(&local_78,puVar4);
          cVar3 = *(char *)(param_1 + 99);
          goto LAB_00421303;
        }
        *(undefined4 *)(puVar4 + 0x10) = *(undefined4 *)(param_2 + 0x10);
LAB_00421292:
        *(undefined8 *)(puVar4 + 0x58) = 0;
        clearSelect(param_1,puVar4,1);
        break;
      }
LAB_00421303:
      *(undefined4 *)(puVar4 + 0x10) = *(undefined4 *)(param_2 + 0x10);
      if (cVar3 != '\0') goto LAB_00421292;
      *local_a0 = puVar4;
      param_2 = *(undefined1 **)(param_2 + 0x50);
      local_a0 = (undefined8 *)(puVar4 + 0x50);
      puVar8 = puVar4;
    } while (param_2 != (undefined1 *)0x0);
  }
  if (local_40 != *(long *)(in_FS_OFFSET + 0x28)) {
                    /* WARNING: Subroutine does not return */
    __stack_chk_fail();
  }
  return local_80;
}

