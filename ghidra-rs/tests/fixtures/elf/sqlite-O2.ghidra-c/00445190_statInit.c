
void statInit(long *param_1,undefined8 param_2,undefined8 *param_3)

{
  undefined8 uVar1;
  int iVar2;
  undefined4 uVar3;
  uint uVar4;
  undefined4 uVar5;
  undefined8 *puVar6;
  
  uVar1 = *(undefined8 *)(*param_1 + 0x28);
  iVar2 = sqlite3VdbeIntValue(*param_3);
  uVar3 = sqlite3VdbeIntValue(param_3[1]);
  uVar4 = iVar2 + 1U & 0xfffffffe;
  puVar6 = (undefined8 *)sqlite3DbMallocZero(uVar1,(long)(int)(uVar4 * 8 + 0x30));
  if (puVar6 == (undefined8 *)0x0) {
    sqlite3_result_error_nomem(param_1);
    return;
  }
  *puVar6 = uVar1;
  uVar5 = sqlite3VdbeIntValue(param_3[2]);
  *(undefined4 *)((long)puVar6 + 0xc) = 0;
  uVar1 = param_3[3];
  *(undefined4 *)(puVar6 + 1) = uVar5;
  uVar5 = sqlite3VdbeIntValue(uVar1);
  *(int *)((long)puVar6 + 0x14) = iVar2;
  *(undefined4 *)(puVar6 + 2) = uVar5;
  *(undefined1 *)((long)puVar6 + 0x1c) = 0;
  *(undefined4 *)(puVar6 + 3) = uVar3;
  puVar6[5] = puVar6 + 6;
  puVar6[4] = (long)(puVar6 + 6) + (long)(int)uVar4 * 4;
  setResultStrOrError(param_1,puVar6,0x30,0,statAccumDestructor);
  return;
}

