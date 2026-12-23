
int FUN_1400cf470(byte *param_1,byte *param_2)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  byte *pbVar4;
  longlong lVar5;
  undefined8 local_res18 [2];
  undefined8 *local_40;
  
  iVar2 = 0;
  local_40 = local_res18;
  while( true ) {
    bVar1 = *param_2;
    if (bVar1 == 0x30) {
      iVar3 = 0;
      pbVar4 = param_1;
    }
    else {
      pbVar4 = param_1 + (ulonglong)(bVar1 - 0x31 & 0xff) + 1;
      iVar3 = 0;
      lVar5 = 0;
      do {
        if ((byte)(param_1[lVar5] - 0x3a) < 0xf6) {
          return iVar2;
        }
        iVar3 = (uint)param_1[lVar5] + iVar3 * 10 + -0x30;
        lVar5 = lVar5 + 1;
      } while ((byte)(bVar1 - 0x30) != (char)lVar5);
    }
    if (iVar3 < (char)(param_2[1] - 0x30)) {
      return iVar2;
    }
    if ((int)(uint)*(ushort *)
                    ("argument of ntile must be a positive integer" +
                    (longlong)(char)param_2[2] * 2 + 0x21) < iVar3) {
      return iVar2;
    }
    if (param_2[3] == 0) break;
    if (param_2[3] != *pbVar4) {
      return iVar2;
    }
    *(int *)*local_40 = iVar3;
    param_1 = pbVar4 + 1;
    iVar2 = iVar2 + 1;
    param_2 = param_2 + 4;
    local_40 = local_40 + 1;
  }
  *(int *)*local_40 = iVar3;
  return iVar2 + 1;
}

