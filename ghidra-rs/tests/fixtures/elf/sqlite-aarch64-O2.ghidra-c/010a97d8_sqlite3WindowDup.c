
undefined8 * sqlite3WindowDup(long param_1,undefined8 param_2,undefined8 *param_3)

{
  undefined4 uVar1;
  undefined1 uVar2;
  undefined1 uVar3;
  undefined8 *puVar4;
  usize uVar5;
  ____u8 puVar6;
  undefined8 uVar7;
  long lVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  c_char *pcVar11;
  
  if (param_3 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
  if (param_1 == 0) {
    puVar4 = (undefined8 *)sqlite3Malloc(0x90);
  }
  else {
    if (0x8f < *(ushort *)(param_1 + 0x19c)) {
      puVar4 = *(undefined8 **)(param_1 + 0x1c0);
      if (puVar4 == (undefined8 *)0x0) {
        puVar4 = *(undefined8 **)(param_1 + 0x1b8);
        if (puVar4 == (undefined8 *)0x0) {
          *(int *)(param_1 + 0x1b0) = *(int *)(param_1 + 0x1b0) + 1;
          goto LAB_010a988c;
        }
        *(undefined8 *)(param_1 + 0x1b8) = *puVar4;
      }
      else {
        *(undefined8 *)(param_1 + 0x1c0) = *puVar4;
      }
      *(int *)(param_1 + 0x1a8) = *(int *)(param_1 + 0x1a8) + 1;
      goto LAB_010a98a0;
    }
    if (*(int *)(param_1 + 0x198) == 0) {
      *(int *)(param_1 + 0x1ac) = *(int *)(param_1 + 0x1ac) + 1;
    }
    else if (*(char *)(param_1 + 99) != '\0') {
      return (undefined8 *)0x0;
    }
LAB_010a988c:
    puVar4 = (undefined8 *)dbMallocRawFinish(param_1,0x90);
  }
  if (puVar4 == (undefined8 *)0x0) {
    return (undefined8 *)0x0;
  }
LAB_010a98a0:
  puVar4[3] = 0;
  puVar4[2] = 0;
  puVar4[5] = 0;
  puVar4[4] = 0;
  puVar4[7] = 0;
  puVar4[6] = 0;
  puVar4[9] = 0;
  puVar4[8] = 0;
  puVar4[0xb] = 0;
  puVar4[10] = 0;
  puVar4[0xd] = 0;
  puVar4[0xc] = 0;
  puVar4[0xf] = 0;
  puVar4[0xe] = 0;
  puVar4[0x11] = 0;
  puVar4[0x10] = 0;
  puVar4[1] = 0;
  *puVar4 = 0;
  pcVar11 = (c_char *)*param_3;
  if (pcVar11 == (c_char *)0x0) {
    puVar6 = (____u8)0x0;
  }
  else {
    uVar5 = strlen(pcVar11);
    if (param_1 == 0) {
      puVar6 = (____u8)sqlite3Malloc(uVar5 + 1);
    }
    else {
      puVar6 = (____u8)sqlite3DbMallocRawNN(param_1,uVar5 + 1);
    }
    if (puVar6 != (____u8)0x0) {
      memcpyFast(puVar6,pcVar11,uVar5 + 1);
    }
  }
  pcVar11 = (c_char *)param_3[1];
  *puVar4 = puVar6;
  if (pcVar11 == (c_char *)0x0) {
    puVar6 = (____u8)0x0;
  }
  else {
    uVar5 = strlen(pcVar11);
    if (param_1 == 0) {
      puVar6 = (____u8)sqlite3Malloc(uVar5 + 1);
    }
    else {
      puVar6 = (____u8)sqlite3DbMallocRawNN(param_1,uVar5 + 1);
    }
    if (puVar6 != (____u8)0x0) {
      memcpyFast(puVar6,pcVar11,uVar5 + 1);
    }
  }
  lVar8 = param_3[9];
  puVar4[1] = puVar6;
  if (lVar8 == 0) {
    uVar7 = 0;
  }
  else {
    uVar7 = exprDup(param_1,lVar8,0,0);
  }
  uVar10 = param_3[10];
  uVar9 = param_3[2];
  puVar4[9] = uVar7;
  puVar4[10] = uVar10;
  uVar7 = sqlite3ExprListDup(param_1,uVar9,0);
  uVar9 = param_3[3];
  puVar4[2] = uVar7;
  uVar7 = sqlite3ExprListDup(param_1,uVar9,0);
  uVar2 = *(undefined1 *)(param_3 + 4);
  puVar4[3] = uVar7;
  *(undefined1 *)(puVar4 + 4) = uVar2;
  *(undefined2 *)((long)puVar4 + 0x21) = *(undefined2 *)((long)param_3 + 0x21);
  uVar1 = *(undefined4 *)((long)param_3 + 0x7c);
  lVar8 = param_3[5];
  *(undefined4 *)(puVar4 + 0xc) = *(undefined4 *)(param_3 + 0xc);
  uVar2 = *(undefined1 *)((long)param_3 + 0x24);
  *(undefined4 *)((long)puVar4 + 0x7c) = uVar1;
  uVar3 = *(undefined1 *)((long)param_3 + 0x8c);
  uVar7 = param_3[0xb];
  *(undefined1 *)((long)puVar4 + 0x24) = uVar2;
  *(undefined1 *)((long)puVar4 + 0x8c) = uVar3;
  puVar4[0xb] = uVar7;
  if (lVar8 == 0) {
    uVar7 = 0;
  }
  else {
    uVar7 = exprDup(param_1,lVar8,0,0);
  }
  lVar8 = param_3[6];
  puVar4[5] = uVar7;
  if (lVar8 == 0) {
    uVar7 = 0;
  }
  else {
    uVar7 = exprDup(param_1,lVar8,0,0);
  }
  uVar2 = *(undefined1 *)((long)param_3 + 0x23);
  puVar4[6] = uVar7;
  puVar4[0xe] = param_2;
  *(undefined1 *)((long)puVar4 + 0x23) = uVar2;
  return puVar4;
}

