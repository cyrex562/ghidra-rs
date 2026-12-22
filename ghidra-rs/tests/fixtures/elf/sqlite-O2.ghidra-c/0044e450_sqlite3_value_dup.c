
undefined1 (*) [16] sqlite3_value_dup(undefined8 *param_1)

{
  ushort uVar1;
  undefined8 uVar2;
  int iVar3;
  undefined1 (*pauVar4) [16];
  
  if (param_1 == (undefined8 *)0x0) {
    return (undefined1 (*) [16])0x0;
  }
  iVar3 = sqlite3_initialize();
  if ((iVar3 != 0) ||
     (pauVar4 = (undefined1 (*) [16])sqlite3Malloc(0x38), pauVar4 == (undefined1 (*) [16])0x0)) {
    return (undefined1 (*) [16])0x0;
  }
  *(undefined8 *)pauVar4[3] = 0;
  *pauVar4 = (undefined1  [16])0x0;
  pauVar4[1] = (undefined1  [16])0x0;
  pauVar4[2] = (undefined1  [16])0x0;
  uVar2 = param_1[1];
  *(undefined8 *)*pauVar4 = *param_1;
  *(undefined8 *)(*pauVar4 + 8) = uVar2;
  *(undefined8 *)pauVar4[1] = param_1[2];
  uVar1 = *(ushort *)(*pauVar4 + 8);
  if ((uVar1 & 0x12) == 0) {
    *(ushort *)(*pauVar4 + 8) = uVar1 & 0xfbff;
  }
  else {
    *(ushort *)(*pauVar4 + 8) = uVar1 & 0xf3ff | 0x1000;
    iVar3 = sqlite3VdbeMemMakeWriteable();
    if (iVar3 != 0) {
      sqlite3ValueFree_part_0();
      return (undefined1 (*) [16])0x0;
    }
  }
  return pauVar4;
}

