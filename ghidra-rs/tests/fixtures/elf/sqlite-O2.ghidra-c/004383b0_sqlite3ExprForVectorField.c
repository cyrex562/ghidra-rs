
void sqlite3ExprForVectorField(undefined8 *param_1,char *param_2,int param_3,undefined4 param_4)

{
  long lVar1;
  long lVar2;
  
  if (*param_2 == -0x77) {
    lVar2 = sqlite3PExpr(param_1,0xb1,0,0);
    if (lVar2 != 0) {
      *(undefined4 *)(lVar2 + 0x2c) = param_4;
      *(short *)(lVar2 + 0x30) = (short)param_3;
      *(char **)(lVar2 + 0x10) = param_2;
    }
    return;
  }
  if (*param_2 != -0x50) {
    exprDup(*param_1,param_2,0,0);
    return;
  }
  lVar2 = *(long *)(param_2 + 0x20) + (long)param_3 * 0x18;
  lVar1 = *(long *)(lVar2 + 8);
  if (1 < *(byte *)((long)param_1 + 0x10c)) {
    *(undefined8 *)(lVar2 + 8) = 0;
    return;
  }
  if (lVar1 == 0) {
    return;
  }
  exprDup(*param_1,lVar1,0,0);
  return;
}

