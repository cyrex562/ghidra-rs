
void preserveExpr(long param_1,undefined8 *param_2)

{
  long lVar1;
  undefined8 uVar2;
  undefined8 *puVar3;
  
  if (*(long *)(param_1 + 0x20) == 0) {
    puVar3 = (undefined8 *)sqlite3Malloc(0x58);
  }
  else {
    puVar3 = (undefined8 *)sqlite3DbMallocRawNN(*(long *)(param_1 + 0x20),0x58);
  }
  if (puVar3 != (undefined8 *)0x0) {
    lVar1 = *(long *)(param_1 + 0x18);
    *puVar3 = *(undefined8 *)(lVar1 + 0x58);
    *(undefined8 **)(lVar1 + 0x58) = puVar3;
    puVar3[1] = param_2;
    uVar2 = param_2[1];
    puVar3[2] = *param_2;
    puVar3[3] = uVar2;
    uVar2 = param_2[3];
    puVar3[4] = param_2[2];
    puVar3[5] = uVar2;
    uVar2 = param_2[5];
    puVar3[6] = param_2[4];
    puVar3[7] = uVar2;
    uVar2 = param_2[7];
    puVar3[8] = param_2[6];
    puVar3[9] = uVar2;
    puVar3[10] = param_2[8];
  }
  return;
}

