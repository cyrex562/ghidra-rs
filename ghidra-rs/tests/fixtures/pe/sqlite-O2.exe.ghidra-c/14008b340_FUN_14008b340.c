
undefined8 FUN_14008b340(longlong param_1,char *param_2)

{
  undefined8 *puVar1;
  longlong *plVar2;
  undefined8 uVar3;
  
  puVar1 = *(undefined8 **)(param_1 + 0x28);
  if (*(char *)(puVar1 + 8) == '\0') {
    param_2[7] = param_2[7] | 0x40;
  }
  uVar3 = 0;
  if (*param_2 == -0x65) {
    plVar2 = (longlong *)*puVar1;
    if (*(char *)(*plVar2 + 0xc5) == '\0') {
      FUN_1400117e0(plVar2);
      uVar3 = 2;
    }
    else {
      *param_2 = 'x';
    }
  }
  return uVar3;
}

