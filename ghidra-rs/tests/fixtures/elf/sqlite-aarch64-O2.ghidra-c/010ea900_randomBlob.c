
void randomBlob(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  ulong uVar2;
  long lVar3;
  ulong *puVar4;
  
  puVar4 = (ulong *)*param_3;
  uVar1 = (ushort)puVar4[1];
  if ((uVar1 & 0x24) == 0) {
    if ((uVar1 >> 3 & 1) == 0) {
      if (((uVar1 & 0x12) == 0) || (puVar4[2] == 0)) {
        uVar2 = 0;
      }
      else {
        uVar2 = memIntValue(puVar4);
      }
    }
    else {
      uVar2 = doubleToInt64(*puVar4);
    }
  }
  else {
    uVar2 = *puVar4;
  }
  if ((long)uVar2 < 2) {
    uVar2 = 1;
  }
  lVar3 = contextMalloc(param_1,uVar2);
  if (lVar3 == 0) {
    return;
  }
  sqlite3_randomness(uVar2 & 0xffffffff,lVar3);
  setResultStrOrError(param_1,lVar3,uVar2 & 0xffffffff,0,sqlite3_free);
  return;
}

