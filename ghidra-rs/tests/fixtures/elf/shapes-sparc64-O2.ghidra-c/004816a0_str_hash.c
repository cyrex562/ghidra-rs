
/* WARNING: Removing unreachable block (ram,0x004816a0) */
/* WARNING: Removing unreachable block (ram,0x004816ec) */

uint str_hash(byte *param_1)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  
  bVar1 = *param_1;
  if (bVar1 == 0) {
    uVar2 = 0x1505;
  }
  else {
    uVar2 = 0x1505;
    do {
      uVar3 = (uint)bVar1;
      param_1 = param_1 + 1;
      bVar1 = *param_1;
      uVar2 = uVar2 * 0x21 + uVar3;
    } while (bVar1 != 0);
    uVar2 = uVar2 & 0x7fffffff;
  }
  return uVar2;
}

