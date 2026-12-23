
long rowSetNDeepTree(long *param_1,int param_2)

{
  long lVar1;
  undefined8 uVar2;
  long lVar3;
  
  lVar1 = *param_1;
  if (lVar1 != 0) {
    if (param_2 < 2) {
      *param_1 = *(long *)(lVar1 + 8);
      *(undefined8 *)(lVar1 + 8) = 0;
      *(undefined8 *)(lVar1 + 0x10) = 0;
    }
    else {
      lVar1 = rowSetNDeepTree(param_1,param_2 + -1);
      lVar3 = *param_1;
      if (lVar3 != 0) {
        *(long *)(lVar3 + 0x10) = lVar1;
        *param_1 = *(long *)(lVar3 + 8);
        uVar2 = rowSetNDeepTree(param_1,param_2 + -1);
        *(undefined8 *)(lVar3 + 8) = uVar2;
        lVar1 = lVar3;
      }
    }
  }
  return lVar1;
}

