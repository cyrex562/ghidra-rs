
void randomBlob(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  int iVar1;
  ulong uVar2;
  long lVar3;
  ulong uVar4;
  
  uVar2 = sqlite3VdbeIntValue(*param_3);
  uVar4 = 1;
  if (0 < (long)uVar2) {
    uVar4 = uVar2;
  }
  lVar3 = contextMalloc(param_1,uVar4);
  if (lVar3 == 0) {
    return;
  }
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    if ((int)uVar4 < 1) {
      sqlite3Prng = 0;
    }
    else {
      sqlite3_randomness_part_0(uVar4 & 0xffffffff,lVar3);
    }
  }
  setResultStrOrError(param_1,lVar3,uVar4 & 0xffffffff,0,sqlite3_free);
  return;
}

