
undefined8 whereIndexExprTransColumn(long param_1,char *param_2)

{
  short sVar1;
  undefined4 uVar2;
  undefined4 uVar3;
  long lVar4;
  char cVar5;
  
  if (*param_2 == -0x5a) {
    lVar4 = *(long *)(param_1 + 0x28);
    if ((*(int *)(param_2 + 0x2c) == *(int *)(lVar4 + 8)) &&
       ((int)*(short *)(param_2 + 0x30) == *(int *)(lVar4 + 0x14))) {
      preserveExpr(lVar4);
      sVar1 = *(short *)(param_2 + 0x30);
      if (sVar1 < 0) {
        cVar5 = 'D';
      }
      else {
        cVar5 = 'D';
        if (sVar1 < *(short *)(*(long *)(param_2 + 0x40) + 0x36)) {
          cVar5 = *(char *)((long)sVar1 * 0x10 + *(long *)(*(long *)(param_2 + 0x40) + 8) + 9);
        }
      }
      param_2[1] = cVar5;
      uVar2 = *(undefined4 *)(lVar4 + 0xc);
      uVar3 = *(undefined4 *)(lVar4 + 0x10);
      param_2[0x40] = '\0';
      param_2[0x41] = '\0';
      param_2[0x42] = '\0';
      param_2[0x43] = '\0';
      param_2[0x44] = '\0';
      param_2[0x45] = '\0';
      param_2[0x46] = '\0';
      param_2[0x47] = '\0';
      *(undefined4 *)(param_2 + 0x2c) = uVar2;
      *(short *)(param_2 + 0x30) = (short)uVar3;
      return 0;
    }
  }
  return 0;
}

