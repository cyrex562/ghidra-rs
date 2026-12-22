
undefined8 * sqlite3WindowDup(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  undefined1 uVar1;
  undefined4 uVar2;
  long lVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  
  if (param_3 != (undefined8 *)0x0) {
    puVar4 = (undefined8 *)sqlite3DbMallocZero(param_1,0x90);
    if (puVar4 != (undefined8 *)0x0) {
      uVar5 = sqlite3DbStrDup(param_1,*param_3);
      uVar6 = param_3[1];
      *puVar4 = uVar5;
      uVar6 = sqlite3DbStrDup(param_1,uVar6);
      lVar3 = param_3[9];
      puVar4[1] = uVar6;
      uVar6 = 0;
      if (lVar3 != 0) {
        uVar6 = exprDup(param_1,lVar3,0,0);
      }
      uVar5 = param_3[10];
      puVar4[9] = uVar6;
      puVar4[10] = uVar5;
      uVar5 = sqlite3ExprListDup(param_1,param_3[2],0);
      uVar6 = param_3[3];
      puVar4[2] = uVar5;
      uVar6 = sqlite3ExprListDup(param_1,uVar6,0);
      puVar4[3] = uVar6;
      uVar1 = *(undefined1 *)((long)param_3 + 0x22);
      *(undefined2 *)(puVar4 + 4) = *(undefined2 *)(param_3 + 4);
      *(undefined1 *)((long)puVar4 + 0x22) = uVar1;
      *(undefined1 *)((long)puVar4 + 0x24) = *(undefined1 *)((long)param_3 + 0x24);
      uVar2 = *(undefined4 *)((long)param_3 + 0x7c);
      *(undefined4 *)(puVar4 + 0xc) = *(undefined4 *)(param_3 + 0xc);
      uVar6 = param_3[0xb];
      *(undefined4 *)((long)puVar4 + 0x7c) = uVar2;
      puVar4[0xb] = uVar6;
      *(undefined1 *)((long)puVar4 + 0x8c) = *(undefined1 *)((long)param_3 + 0x8c);
      uVar6 = 0;
      if (param_3[5] != 0) {
        uVar6 = exprDup(param_1,param_3[5],0,0);
      }
      puVar4[5] = uVar6;
      uVar6 = 0;
      if (param_3[6] != 0) {
        uVar6 = exprDup(param_1,param_3[6],0,0);
      }
      puVar4[6] = uVar6;
      puVar4[0xe] = param_2;
      *(undefined1 *)((long)puVar4 + 0x23) = *(undefined1 *)((long)param_3 + 0x23);
      return puVar4;
    }
  }
  return (undefined8 *)0x0;
}

