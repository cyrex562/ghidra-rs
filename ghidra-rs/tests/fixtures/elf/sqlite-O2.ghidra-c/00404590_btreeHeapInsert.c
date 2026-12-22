
void btreeHeapInsert(uint *param_1,uint param_2)

{
  uint *puVar1;
  uint uVar2;
  uint uVar3;
  ulong uVar4;
  
  uVar2 = *param_1 + 1;
  uVar4 = (ulong)uVar2;
  *param_1 = uVar2;
  param_1[uVar4] = param_2;
  uVar3 = uVar2 >> 1;
  if (uVar2 >> 1 == 0) {
    return;
  }
  while( true ) {
    puVar1 = param_1 + uVar3;
    uVar2 = *puVar1;
    if (uVar2 <= param_2) {
      return;
    }
    *puVar1 = param_2;
    param_1[uVar4] = uVar2;
    if (uVar3 >> 1 == 0) break;
    param_2 = *puVar1;
    uVar4 = (ulong)uVar3;
    uVar3 = uVar3 >> 1;
  }
  return;
}

