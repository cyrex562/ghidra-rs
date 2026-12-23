
undefined8
accessPayloadChecked(char *param_1,undefined4 param_2,undefined4 param_3,undefined8 param_4)

{
  undefined8 uVar1;
  
  if (*param_1 == '\x01') {
    uVar1 = 4;
  }
  else {
    uVar1 = btreeRestoreCursorPosition();
    if ((int)uVar1 == 0) {
      uVar1 = accessPayload(param_1,param_2,param_3,param_4,0);
      return uVar1;
    }
  }
  return uVar1;
}

