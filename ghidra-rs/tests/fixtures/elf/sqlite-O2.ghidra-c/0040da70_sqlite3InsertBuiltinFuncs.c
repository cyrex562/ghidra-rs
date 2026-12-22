
void sqlite3InsertBuiltinFuncs(long param_1,int param_2)

{
  long lVar1;
  byte bVar2;
  char *__s;
  long lVar3;
  uint uVar4;
  int iVar5;
  size_t sVar6;
  long lVar7;
  long lVar8;
  
  lVar1 = param_1 + (long)param_2 * 0x48;
  while( true ) {
    __s = *(char **)(param_1 + 0x38);
    if (__s == (char *)0x0) {
      uVar4 = 0;
    }
    else {
      sVar6 = strlen(__s);
      uVar4 = (uint)sVar6 & 0x3fffffff;
    }
    iVar5 = (int)((int)*__s + uVar4) % 0x17;
    lVar3 = (&sqlite3BuiltinFunctions)[iVar5];
    if (lVar3 != 0) break;
LAB_0040db51:
    *(undefined8 *)(param_1 + 0x10) = 0;
    *(long *)(param_1 + 0x40) = lVar3;
    (&sqlite3BuiltinFunctions)[iVar5] = param_1;
LAB_0040db2d:
    param_1 = param_1 + 0x48;
    if (lVar1 == param_1) {
      return;
    }
  }
  lVar8 = lVar3;
LAB_0040daf0:
  lVar7 = 0;
  do {
    bVar2 = *(byte *)(*(long *)(lVar8 + 0x38) + lVar7);
    if (bVar2 == __s[lVar7]) {
      if (bVar2 == 0) {
        *(undefined8 *)(param_1 + 0x10) = *(undefined8 *)(lVar8 + 0x10);
        *(long *)(lVar8 + 0x10) = param_1;
        goto LAB_0040db2d;
      }
    }
    else if (sqlite3UpperToLower[bVar2] != sqlite3UpperToLower[(byte)__s[lVar7]]) break;
    lVar7 = lVar7 + 1;
  } while( true );
  lVar8 = *(long *)(lVar8 + 0x40);
  if (lVar8 == 0) goto LAB_0040db51;
  goto LAB_0040daf0;
}

