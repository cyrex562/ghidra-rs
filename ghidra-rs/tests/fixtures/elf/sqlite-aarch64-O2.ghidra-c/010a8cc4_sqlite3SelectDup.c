
undefined8 sqlite3SelectDup(long param_1,undefined1 *param_2,undefined4 param_3)

{
  uint uVar1;
  undefined1 uVar2;
  undefined1 *puVar3;
  undefined8 uVar4;
  long lVar5;
  char cVar6;
  undefined1 *puVar7;
  long lVar8;
  undefined8 *puVar9;
  long *plVar10;
  undefined8 local_98;
  long local_90;
  code *pcStack_88;
  code *local_80;
  undefined8 uStack_78;
  undefined1 *local_68;
  
  local_98 = 0;
  if (param_2 != (undefined1 *)0x0) {
    puVar7 = (undefined1 *)0x0;
    puVar9 = &local_98;
    do {
      puVar3 = (undefined1 *)sqlite3DbMallocRawNN(param_1,0x80);
      if (puVar3 == (undefined1 *)0x0) {
        return local_98;
      }
      uVar4 = sqlite3ExprListDup(param_1,*(undefined8 *)(param_2 + 0x20),param_3);
      *(undefined8 *)(puVar3 + 0x20) = uVar4;
      uVar4 = sqlite3SrcListDup(param_1,*(undefined8 *)(param_2 + 0x28),param_3);
      *(undefined8 *)(puVar3 + 0x28) = uVar4;
      if (*(long *)(param_2 + 0x30) == 0) {
        uVar4 = 0;
      }
      else {
        uVar4 = exprDup(param_1,*(long *)(param_2 + 0x30),param_3,0);
      }
      *(undefined8 *)(puVar3 + 0x30) = uVar4;
      uVar4 = sqlite3ExprListDup(param_1,*(undefined8 *)(param_2 + 0x38),param_3);
      *(undefined8 *)(puVar3 + 0x38) = uVar4;
      if (*(long *)(param_2 + 0x40) == 0) {
        uVar4 = 0;
      }
      else {
        uVar4 = exprDup(param_1,*(long *)(param_2 + 0x40),param_3,0);
      }
      *(undefined8 *)(puVar3 + 0x40) = uVar4;
      uVar4 = sqlite3ExprListDup(param_1,*(undefined8 *)(param_2 + 0x48),param_3);
      *(undefined8 *)(puVar3 + 0x48) = uVar4;
      uVar2 = *param_2;
      *(undefined1 **)(puVar3 + 0x58) = puVar7;
      *(undefined8 *)(puVar3 + 0x50) = 0;
      *puVar3 = uVar2;
      if (*(long *)(param_2 + 0x60) == 0) {
        uVar4 = 0;
      }
      else {
        uVar4 = exprDup(param_1,*(long *)(param_2 + 0x60),param_3,0);
      }
      *(undefined8 *)(puVar3 + 0x60) = uVar4;
      *(undefined8 *)(puVar3 + 8) = 0;
      uVar1 = *(uint *)(param_2 + 4);
      *(undefined8 *)(puVar3 + 0x14) = 0xffffffffffffffff;
      *(uint *)(puVar3 + 4) = uVar1 & 0xffffffdf;
      *(undefined2 *)(puVar3 + 2) = *(undefined2 *)(param_2 + 2);
      uVar4 = sqlite3WithDup(param_1,*(undefined8 *)(param_2 + 0x68));
      *(undefined8 *)(puVar3 + 0x68) = uVar4;
      *(undefined8 *)(puVar3 + 0x70) = 0;
      lVar8 = *(long *)(param_2 + 0x78);
      local_90 = 0;
      if (lVar8 != 0) {
        plVar10 = &local_90;
        do {
          lVar5 = sqlite3WindowDup(param_1,0,lVar8);
          *plVar10 = lVar5;
          if (lVar5 == 0) break;
          lVar8 = *(long *)(lVar8 + 0x40);
          plVar10 = (long *)(lVar5 + 0x40);
        } while (lVar8 != 0);
      }
      *(long *)(puVar3 + 0x78) = local_90;
      cVar6 = *(char *)(param_1 + 99);
      if (*(long *)(param_2 + 0x70) != 0) {
        if (cVar6 != '\0') {
          *(undefined4 *)(puVar3 + 0x10) = *(undefined4 *)(param_2 + 0x10);
          goto LAB_010a8ec0;
        }
        local_80 = gatherSelectWindowsSelectCallback;
        uStack_78 = 0;
        local_90 = 0;
        pcStack_88 = gatherSelectWindowsCallback;
        local_68 = puVar3;
        sqlite3WalkSelect(&local_90,puVar3);
        cVar6 = *(char *)(param_1 + 99);
      }
      *(undefined4 *)(puVar3 + 0x10) = *(undefined4 *)(param_2 + 0x10);
      if (cVar6 != '\0') {
LAB_010a8ec0:
        *(undefined8 *)(puVar3 + 0x58) = 0;
        clearSelect(param_1,puVar3,1);
        return local_98;
      }
      *puVar9 = puVar3;
      param_2 = *(undefined1 **)(param_2 + 0x50);
      puVar7 = puVar3;
      puVar9 = (undefined8 *)(puVar3 + 0x50);
    } while (param_2 != (undefined1 *)0x0);
  }
  return local_98;
}

