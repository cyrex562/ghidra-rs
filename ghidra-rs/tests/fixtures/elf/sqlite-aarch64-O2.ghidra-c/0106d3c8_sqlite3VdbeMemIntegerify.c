
void sqlite3VdbeMemIntegerify(undefined8 *param_1)

{
  undefined8 uVar1;
  ushort uVar2;
  
  uVar2 = *(ushort *)(param_1 + 1);
  if ((uVar2 & 0x24) == 0) {
    if ((uVar2 >> 3 & 1) == 0) {
      if ((uVar2 & 0x12) == 0) {
        uVar1 = 0;
      }
      else {
        uVar1 = 0;
        if (param_1[2] != 0) {
          uVar1 = memIntValue();
          uVar2 = *(ushort *)(param_1 + 1);
        }
      }
    }
    else {
      uVar1 = doubleToInt64(*param_1);
    }
  }
  else {
    uVar1 = *param_1;
  }
  *param_1 = uVar1;
  *(ushort *)(param_1 + 1) = uVar2 & 0x3e40 | 4;
  return;
}

