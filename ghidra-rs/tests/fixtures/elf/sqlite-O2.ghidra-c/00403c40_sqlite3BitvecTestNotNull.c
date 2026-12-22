
uint sqlite3BitvecTestNotNull(uint *param_1,int param_2)

{
  ulong uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  
  uVar3 = param_2 - 1;
  if (*param_1 <= uVar3) {
    return 0;
  }
  while( true ) {
    uVar4 = param_1[2];
    if (uVar4 == 0) break;
    uVar1 = (ulong)uVar3;
    uVar3 = uVar3 % uVar4;
    param_1 = *(uint **)(param_1 + (uVar1 / uVar4) * 2 + 4);
    if (param_1 == (uint *)0x0) {
      return 0;
    }
  }
  if (*param_1 < 0xf81) {
    return (int)(uint)*(byte *)((long)param_1 + (ulong)(uVar3 >> 3) + 0x10) >> ((byte)uVar3 & 7) & 1
    ;
  }
  uVar2 = uVar3 % 0x7c;
  uVar4 = param_1[(ulong)uVar2 + 4];
  if (uVar4 == 0) {
    return 0;
  }
  do {
    if (uVar3 + 1 == uVar4) {
      return 1;
    }
    uVar2 = (uVar2 + 1) % 0x7c;
    uVar4 = param_1[(ulong)uVar2 + 4];
  } while (uVar4 != 0);
  return 0;
}

