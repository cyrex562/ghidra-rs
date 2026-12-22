
undefined8 whereIndexExprTransNode(long param_1,undefined1 *param_2)

{
  undefined4 uVar1;
  undefined8 *puVar2;
  undefined1 *puVar3;
  undefined1 uVar4;
  int iVar5;
  
  puVar2 = *(undefined8 **)(param_1 + 0x28);
  puVar3 = (undefined1 *)*puVar2;
  if ((param_2 == (undefined1 *)0x0) || (puVar3 == (undefined1 *)0x0)) {
    if (puVar3 == param_2) goto LAB_0043e755;
  }
  else {
    iVar5 = sqlite3ExprCompare_part_0(0,param_2,puVar3,*(undefined4 *)(puVar2 + 1));
    if (iVar5 == 0) {
LAB_0043e755:
      preserveExpr(puVar2,param_2);
      uVar4 = sqlite3ExprAffinity(param_2);
      *param_2 = 0xa6;
      param_2[1] = uVar4;
      *(undefined4 *)(param_2 + 0x2c) = *(undefined4 *)((long)puVar2 + 0xc);
      uVar1 = *(undefined4 *)(puVar2 + 2);
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xfcfbefff;
      *(short *)(param_2 + 0x30) = (short)uVar1;
      *(undefined8 *)(param_2 + 0x40) = 0;
      return 1;
    }
  }
  return 0;
}

