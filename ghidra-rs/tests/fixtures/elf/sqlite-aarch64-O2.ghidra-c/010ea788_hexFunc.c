
void hexFunc(undefined8 param_1,undefined8 param_2,undefined8 *param_3)

{
  byte bVar1;
  ushort uVar2;
  int iVar3;
  byte *pbVar4;
  undefined1 *puVar5;
  int *piVar6;
  undefined1 *puVar7;
  int iVar8;
  undefined1 *puVar9;
  
  pbVar4 = (byte *)sqlite3_value_blob(*param_3);
  piVar6 = (int *)*param_3;
  uVar2 = *(ushort *)(piVar6 + 2);
  if (((uVar2 >> 1 & 1) == 0) || (*(char *)((long)piVar6 + 10) != '\x01')) {
    if ((uVar2 >> 4 & 1) == 0) {
      if ((uVar2 & 1) == 0) {
        iVar3 = valueBytes(piVar6,1);
      }
      else {
        iVar3 = 0;
      }
    }
    else {
      iVar3 = piVar6[3];
      if ((uVar2 >> 0xe & 1) != 0) {
        iVar3 = *piVar6 + iVar3;
      }
    }
  }
  else {
    iVar3 = piVar6[3];
  }
  puVar5 = (undefined1 *)contextMalloc(param_1,(long)iVar3 << 1 | 1);
  if (puVar5 == (undefined1 *)0x0) {
    return;
  }
  puVar7 = puVar5;
  if (0 < iVar3) {
    puVar9 = puVar5;
    iVar8 = iVar3;
    do {
      bVar1 = *pbVar4;
      iVar8 = iVar8 + -1;
      *puVar9 = hexdigits[bVar1 >> 4];
      puVar7 = puVar9 + 2;
      puVar9[1] = hexdigits[(ulong)bVar1 & 0xf];
      puVar9 = puVar7;
      pbVar4 = pbVar4 + 1;
    } while (iVar8 != 0);
  }
  *puVar7 = 0;
  setResultStrOrError(param_1,puVar5,iVar3 << 1,1,sqlite3_free);
  return;
}

