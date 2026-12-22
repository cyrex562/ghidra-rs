
undefined8 propagateConstantExprRewrite(long param_1,char *param_2)

{
  undefined4 uVar1;
  long lVar2;
  char cVar3;
  undefined8 uVar4;
  
  lVar2 = *(long *)(param_1 + 0x28);
  if ((*(int *)(lVar2 + 0x18) == 0) || ((4 < (byte)(*param_2 - 0x35U) && (*param_2 != '-')))) {
    uVar4 = propagateConstantExprRewriteOne(lVar2,param_2);
    return uVar4;
  }
  propagateConstantExprRewriteOne(lVar2,*(undefined8 *)(param_2 + 0x10),0);
  if (**(char **)(lVar2 + 8) != '\0') {
    return 1;
  }
  cVar3 = sqlite3ExprAffinity(*(undefined8 *)(param_2 + 0x10));
  if (cVar3 == 'B') {
    uVar1 = *(undefined4 *)(lVar2 + 0x18);
  }
  else {
    propagateConstantExprRewriteOne(lVar2,*(undefined8 *)(param_2 + 0x18),0);
    uVar1 = *(undefined4 *)(lVar2 + 0x18);
  }
  uVar4 = propagateConstantExprRewriteOne(lVar2,param_2,uVar1);
  return uVar4;
}

