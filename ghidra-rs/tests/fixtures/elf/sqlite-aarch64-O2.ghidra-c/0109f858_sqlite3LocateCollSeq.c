
long sqlite3LocateCollSeq(long *param_1,undefined8 param_2)

{
  undefined1 uVar1;
  char cVar2;
  long lVar3;
  
  lVar3 = *param_1;
  uVar1 = *(undefined1 *)(lVar3 + 0x60);
  cVar2 = *(char *)(lVar3 + 0xc5);
  lVar3 = sqlite3FindCollSeq(lVar3,uVar1,param_2,cVar2);
  if ((cVar2 == '\0') && ((lVar3 == 0 || (*(long *)(lVar3 + 0x18) == 0)))) {
    lVar3 = sqlite3GetCollSeq(param_1,uVar1,lVar3,param_2);
    return lVar3;
  }
  return lVar3;
}

