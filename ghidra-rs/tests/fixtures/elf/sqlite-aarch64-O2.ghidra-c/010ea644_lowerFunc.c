
void lowerFunc(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  ushort uVar1;
  uint uVar2;
  undefined1 *puVar3;
  int *piVar4;
  ulong uVar5;
  undefined1 *puVar6;
  byte *pbVar7;
  
  piVar4 = (int *)*param_3;
  if ((((*(ushort *)(piVar4 + 2) ^ 0xffff) & 0x202) == 0) &&
     (*(char *)((long)piVar4 + 10) == '\x01')) {
    pbVar7 = *(byte **)(piVar4 + 4);
    uVar1 = *(ushort *)(piVar4 + 2);
  }
  else if ((*(ushort *)(piVar4 + 2) & 1) == 0) {
    pbVar7 = (byte *)valueToText(piVar4,1);
    piVar4 = (int *)*param_3;
    uVar1 = *(ushort *)(piVar4 + 2);
  }
  else {
    pbVar7 = (byte *)0x0;
    uVar1 = *(ushort *)(piVar4 + 2);
  }
  if (((uVar1 >> 1 & 1) == 0) || (*(char *)((long)piVar4 + 10) != '\x01')) {
    if ((uVar1 >> 4 & 1) == 0) {
      if ((uVar1 & 1) == 0) {
        uVar2 = valueBytes(piVar4,1);
      }
      else {
        uVar2 = 0;
      }
    }
    else {
      uVar2 = piVar4[3];
      if ((uVar1 >> 0xe & 1) != 0) {
        uVar2 = *piVar4 + uVar2;
      }
    }
  }
  else {
    uVar2 = piVar4[3];
  }
  if ((pbVar7 == (byte *)0x0) ||
     (puVar3 = (undefined1 *)contextMalloc(param_1,(long)(int)uVar2 + 1),
     puVar3 == (undefined1 *)0x0)) {
    return;
  }
  if (0 < (int)uVar2) {
    uVar5 = (ulong)uVar2;
    puVar6 = puVar3;
    do {
      uVar5 = uVar5 - 1;
      *puVar6 = sqlite3UpperToLower[*pbVar7];
      puVar6 = puVar6 + 1;
      pbVar7 = pbVar7 + 1;
    } while (uVar5 != 0);
  }
  setResultStrOrError(param_1,puVar3,uVar2,1,sqlite3_free);
  return;
}

