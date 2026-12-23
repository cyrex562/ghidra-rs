
undefined4 weighted(double *param_1,int param_2)

{
  double *pdVar1;
  uint uVar2;
  undefined1 *puVar3;
  double dVar4;
  double dVar5;
  
  if (param_2 < 1) {
    return 0;
  }
  dVar4 = 0.0;
  puVar3 = weights;
  uVar2 = 0;
  do {
    dVar5 = *param_1;
    param_1 = param_1 + 1;
    param_2 = param_2 + -1;
    pdVar1 = (double *)(puVar3 + (uVar2 / 5) * -0x28);
    puVar3 = puVar3 + 8;
    dVar4 = dVar4 + dVar5 * *pdVar1;
    uVar2 = uVar2 + 1;
  } while (param_2 != 0);
  return SUB84(dVar4,0);
}

