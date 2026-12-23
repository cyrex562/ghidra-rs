
uint FUN_1001698c(uint param_1)

{
  float extraout_r0;
  float extraout_r0_00;
  float extraout_r0_01;
  uint uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  undefined1 auStack_1e [2];
  undefined1 *local_1c;
  
  uVar1 = (param_1 & 0x7fff) >> 10;
  uVar2 = param_1;
  if (uVar1 < 0x19) {
    uVar3 = (uint)(short)param_1;
    if (uVar1 < 0xf) {
      FUN_100299e0(param_1);
      uVar2 = FUN_10028e38((uint)(extraout_r0_00 + INFINITY));
      local_1c = auStack_1e;
      if ((int)uVar3 < 0) {
        FUN_100299e0(uVar2);
        uVar2 = 0xffffbc00;
        if (extraout_r0_01 == 0.0) {
          uVar2 = param_1;
        }
      }
      else {
        uVar2 = 0;
      }
    }
    else {
      uVar1 = -1 << (9 - ((param_1 & 0xffff) >> 10) & 0xf);
      uVar4 = ~uVar1;
      if ((uVar4 & uVar3) != 0) {
        FUN_100299e0(param_1);
        FUN_10028e38((uint)(extraout_r0 + INFINITY));
        if ((int)uVar3 < 0) {
          uVar3 = uVar3 + uVar4;
        }
        uVar2 = uVar3 & uVar1;
      }
    }
  }
  return uVar2;
}

