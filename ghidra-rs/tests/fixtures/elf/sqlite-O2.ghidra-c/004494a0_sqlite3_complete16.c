
int sqlite3_complete16(undefined8 param_1)

{
  int iVar1;
  undefined1 (*pauVar2) [16];
  long lVar3;
  ushort uVar4;
  
  iVar1 = sqlite3_initialize();
  if (iVar1 == 0) {
    iVar1 = 7;
    pauVar2 = (undefined1 (*) [16])sqlite3Malloc(0x38);
    if (pauVar2 != (undefined1 (*) [16])0x0) {
      *pauVar2 = (undefined1  [16])0x0;
      *(undefined2 *)(*pauVar2 + 8) = 1;
      *(undefined8 *)pauVar2[3] = 0;
      pauVar2[1] = (undefined1  [16])0x0;
      pauVar2[2] = (undefined1  [16])0x0;
      sqlite3VdbeMemSetStr(pauVar2,param_1,0xffffffffffffffff,2,0);
      uVar4 = *(ushort *)(*pauVar2 + 8);
      if (((~uVar4 & 0x202) == 0) && ((*pauVar2)[10] == '\x01')) {
        if (*(long *)pauVar2[1] != 0) {
          iVar1 = sqlite3_complete();
        }
      }
      else {
        iVar1 = 7;
        if ((uVar4 & 1) == 0) {
          lVar3 = valueToText(pauVar2,1);
          if (lVar3 != 0) {
            iVar1 = sqlite3_complete(lVar3);
          }
          uVar4 = *(ushort *)(*pauVar2 + 8);
        }
      }
      if (((uVar4 & 0x2400) != 0) || (*(int *)pauVar2[2] != 0)) {
        vdbeMemClear(pauVar2);
      }
      sqlite3DbFreeNN(*(undefined8 *)(pauVar2[2] + 8),pauVar2);
      return iVar1;
    }
  }
  return iVar1;
}

