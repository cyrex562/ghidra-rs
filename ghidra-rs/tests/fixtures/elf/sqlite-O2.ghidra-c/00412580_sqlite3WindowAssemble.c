
long sqlite3WindowAssemble
               (undefined8 *param_1,long param_2,long param_3,long param_4,undefined8 *param_5)

{
  undefined4 uVar1;
  undefined8 uVar2;
  
  uVar2 = *param_1;
  if (param_2 == 0) {
    if (param_3 != 0) {
      exprListDeleteNN(uVar2,param_3);
      uVar2 = *param_1;
    }
    if (param_4 != 0) {
      exprListDeleteNN(uVar2,param_4);
      return 0;
    }
  }
  else {
    *(long *)(param_2 + 0x10) = param_3;
    uVar1 = *(undefined4 *)(param_5 + 1);
    *(long *)(param_2 + 0x18) = param_4;
    uVar2 = sqlite3DbStrNDup(uVar2,*param_5,uVar1);
    *(undefined8 *)(param_2 + 8) = uVar2;
  }
  return param_2;
}

