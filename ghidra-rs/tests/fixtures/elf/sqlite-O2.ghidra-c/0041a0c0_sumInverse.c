
void sumInverse(long param_1,undefined8 param_2,undefined8 *param_3)

{
  char cVar1;
  ushort uVar2;
  double *pdVar3;
  double *pdVar4;
  long lVar5;
  double dVar6;
  
  if ((*(byte *)(*(long *)(param_1 + 0x10) + 9) & 0x20) == 0) {
    pdVar4 = (double *)createAggContext(param_1,0x20);
  }
  else {
    pdVar4 = *(double **)(*(long *)(param_1 + 0x10) + 0x10);
  }
  pdVar3 = (double *)*param_3;
  uVar2 = *(ushort *)(pdVar3 + 1);
  cVar1 = aType_70[uVar2 & 0x3f];
  if (cVar1 == '\x03') {
    applyNumericAffinity(pdVar3,0);
    uVar2 = *(ushort *)(pdVar3 + 1);
    cVar1 = aType_70[uVar2 & 0x3f];
  }
  if ((pdVar4 != (double *)0x0) && (cVar1 != '\x05')) {
    pdVar4[2] = (double)((long)pdVar4[2] + -1);
    if ((cVar1 == '\x01') && (*(char *)((long)pdVar4 + 0x19) == '\0')) {
      lVar5 = sqlite3VdbeIntValue();
      pdVar4[1] = (double)((long)pdVar4[1] - lVar5);
      *pdVar4 = *pdVar4 - (double)lVar5;
    }
    else {
      if ((uVar2 & 8) == 0) {
        if ((uVar2 & 0x24) == 0) {
          dVar6 = 0.0;
          if ((uVar2 & 0x12) != 0) {
            dVar6 = (double)memRealValue_isra_0(*(undefined1 *)((long)pdVar3 + 10),
                                                *(undefined4 *)((long)pdVar3 + 0xc),pdVar3[2]);
          }
        }
        else {
          dVar6 = (double)(long)*pdVar3;
        }
      }
      else {
        dVar6 = *pdVar3;
      }
      *pdVar4 = *pdVar4 - dVar6;
    }
  }
  return;
}

