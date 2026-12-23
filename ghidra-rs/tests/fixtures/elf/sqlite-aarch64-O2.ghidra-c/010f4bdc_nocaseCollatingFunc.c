
int nocaseCollatingFunc(undefined8 param_1,int param_2,byte *param_3,int param_4,byte *param_5)

{
  int iVar1;
  byte bVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  
  iVar3 = param_2;
  if (param_4 <= param_2) {
    iVar3 = param_4;
  }
  if (param_3 == (byte *)0x0) {
    iVar3 = -(uint)(param_5 != (byte *)0x0);
LAB_010f4c50:
    iVar1 = param_2 - param_4;
    if (iVar3 != 0) {
      iVar1 = iVar3;
    }
    return iVar1;
  }
  if (param_5 == (byte *)0x0) {
    return 1;
  }
  if (0 < iVar3) {
    uVar4 = iVar3 + 1;
    do {
      if ((ulong)*param_3 == 0) {
        uVar5 = 0;
        bVar2 = sqlite3UpperToLower[*param_5];
LAB_010f4c4c:
        iVar3 = uVar5 - bVar2;
        goto LAB_010f4c50;
      }
      uVar5 = (uint)(byte)sqlite3UpperToLower[*param_3];
      bVar2 = sqlite3UpperToLower[*param_5];
      if (sqlite3UpperToLower[*param_3] != bVar2) goto LAB_010f4c4c;
      uVar4 = uVar4 - 1;
      param_3 = param_3 + 1;
      param_5 = param_5 + 1;
    } while (1 < uVar4);
  }
  return param_2 - param_4;
}

