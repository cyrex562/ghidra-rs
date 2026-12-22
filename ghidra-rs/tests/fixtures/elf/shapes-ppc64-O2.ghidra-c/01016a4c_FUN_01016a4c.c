
undefined8 FUN_01016a4c(byte *param_1,ulong param_2)

{
  int *piVar1;
  byte bVar2;
  undefined8 uVar3;
  long in_r13;
  
  uVar3 = 1;
  if (param_1 != (byte *)0x0) {
    bVar2 = (byte)param_2;
    if ((param_2 & 0xffffffff) < 0x80) {
      *param_1 = bVar2;
    }
    else {
      if (**(long **)(in_r13 + -0x7030) == 0) {
        if ((param_2 & 0xffffff80) == 0xdf80) {
          *param_1 = bVar2;
          return 1;
        }
      }
      else {
        if ((param_2 & 0xffffffff) < 0x800) {
          *param_1 = (byte)((param_2 & 0xffffffff) >> 6) | 0xc0;
          param_1[1] = bVar2 & 0x3f | 0x80;
          return 2;
        }
        if (((param_2 & 0xffffffff) < 0xd800) || ((param_2 & 0xffffe000) == 0xe000)) {
          param_1[1] = (byte)((param_2 & 0xffffffff) >> 6) & 0x3f | 0x80;
          param_1[2] = bVar2 & 0x3f | 0x80;
          *param_1 = (byte)((param_2 & 0xffffffff) >> 0xc) | 0xe0;
          return 3;
        }
        if ((param_2 - 0x10000 & 0xfff00000) == 0) {
          param_1[1] = (byte)((param_2 & 0xffffffff) >> 0xc) & 0x3f | 0x80;
          param_1[2] = (byte)((param_2 & 0xffffffff) >> 6) & 0x3f | 0x80;
          param_1[3] = bVar2 & 0x3f | 0x80;
          *param_1 = (byte)((param_2 & 0xffffffff) >> 0x12) | 0xf0;
          return 4;
        }
      }
      piVar1 = __errno_location();
      uVar3 = 0xffffffffffffffff;
      *piVar1 = 0x54;
    }
  }
  return uVar3;
}

