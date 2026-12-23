
int FUN_140008100(undefined8 param_1,int param_2,undefined1 (*param_3) [16])

{
  undefined4 uVar1;
  longlong lVar2;
  int iVar3;
  int iVar4;
  byte local_38 [16];
  
  FUN_1400d1de0(param_3,0,(longlong)param_2);
  (*(code *)PTR_GetSystemTime_14011c2c0)(local_38);
  lVar2 = 0;
  iVar4 = 0;
  do {
    (*param_3)[iVar4] = (*param_3)[iVar4] ^ local_38[lVar2];
    iVar3 = iVar4 + 1;
    if (param_2 <= iVar3) {
      iVar3 = 0;
    }
    iVar4 = iVar3 + 1;
    (*param_3)[iVar3] = (*param_3)[iVar3] ^ local_38[lVar2 + 1];
    if (param_2 <= iVar4) {
      iVar4 = 0;
    }
    lVar2 = lVar2 + 2;
  } while (lVar2 != 0x10);
  uVar1 = (*(code *)PTR_GetCurrentProcessId_14011c1a0)();
  iVar3 = iVar4 + 1;
  (*param_3)[iVar4] = (*param_3)[iVar4] ^ (byte)uVar1;
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ (byte)((uint)uVar1 >> 8);
  iVar3 = iVar3 + 1;
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ (byte)((uint)uVar1 >> 0x10);
  iVar3 = iVar3 + 1;
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ (byte)((uint)uVar1 >> 0x18);
  iVar3 = iVar3 + 1;
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  uVar1 = (*(code *)PTR_GetTickCount_14011c320)();
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ (byte)uVar1;
  iVar3 = iVar3 + 1;
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ (byte)((uint)uVar1 >> 8);
  iVar3 = iVar3 + 1;
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ (byte)((uint)uVar1 >> 0x10);
  iVar3 = iVar3 + 1;
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ (byte)((uint)uVar1 >> 0x18);
  iVar3 = iVar3 + 1;
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  (*(code *)PTR_QueryPerformanceCounter_14011c4d0)(local_38);
  iVar4 = iVar3 + 1;
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ local_38[0];
  if (param_2 <= iVar4) {
    iVar4 = 0;
  }
  iVar3 = iVar4 + 1;
  (*param_3)[iVar4] = (*param_3)[iVar4] ^ local_38[1];
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ local_38[2];
  iVar3 = iVar3 + 1;
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  iVar4 = iVar3 + 1;
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ local_38[3];
  if (param_2 <= iVar4) {
    iVar4 = 0;
  }
  iVar3 = iVar4 + 1;
  (*param_3)[iVar4] = (*param_3)[iVar4] ^ local_38[4];
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ local_38[5];
  iVar3 = iVar3 + 1;
  if (param_2 <= iVar3) {
    iVar3 = 0;
  }
  iVar4 = iVar3 + 1;
  (*param_3)[iVar3] = (*param_3)[iVar3] ^ local_38[6];
  if (param_2 <= iVar4) {
    iVar4 = 0;
  }
  (*param_3)[iVar4] = (*param_3)[iVar4] ^ local_38[7];
  iVar4 = 0x20;
  if (param_2 < 0x20) {
    iVar4 = param_2;
  }
  return iVar4;
}

