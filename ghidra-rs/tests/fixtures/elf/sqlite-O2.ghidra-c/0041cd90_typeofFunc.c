
void typeofFunc(long *param_1,undefined8 param_2,long *param_3)

{
  int iVar1;
  long lVar2;
  
  iVar1 = sqlite3VdbeMemSetStr
                    (*param_1,(&azType_6)
                              [(int)((byte)aType_70[*(ushort *)(*param_3 + 8) & 0x3f] - 1)],
                     0xffffffffffffffff,1,0);
  if (iVar1 == 0) {
    return;
  }
  lVar2 = *param_1;
  if (iVar1 == 0x12) {
    *(undefined4 *)((long)param_1 + 0x24) = 0x12;
    sqlite3VdbeMemSetStr(lVar2,"string or blob too big",0xffffffffffffffff,1,0);
    return;
  }
  if ((*(byte *)(lVar2 + 9) & 0x24) == 0) {
    *(undefined2 *)(lVar2 + 8) = 1;
  }
  else {
    vdbeMemClearExternAndSetNull();
    lVar2 = *param_1;
  }
  *(undefined4 *)((long)param_1 + 0x24) = 7;
  sqlite3OomFault(*(undefined8 *)(lVar2 + 0x28));
  return;
}

