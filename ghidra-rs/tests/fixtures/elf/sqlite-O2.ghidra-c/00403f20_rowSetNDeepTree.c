
long rowSetNDeepTree(long *param_1,int param_2)

{
  long lVar1;
  long lVar2;
  undefined8 uVar3;
  
  lVar1 = *param_1;
  if (lVar1 != 0) {
    if (param_2 != 1) {
      lVar2 = rowSetNDeepTree();
      lVar1 = *param_1;
      if (lVar1 == 0) {
        return lVar2;
      }
      *(long *)(lVar1 + 0x10) = lVar2;
      *param_1 = *(long *)(lVar1 + 8);
      uVar3 = rowSetNDeepTree(param_1,param_2 + -1);
      *(undefined8 *)(lVar1 + 8) = uVar3;
      return lVar1;
    }
    *param_1 = *(long *)(lVar1 + 8);
    *(undefined1 (*) [16])(lVar1 + 8) = (undefined1  [16])0x0;
  }
  return lVar1;
}

