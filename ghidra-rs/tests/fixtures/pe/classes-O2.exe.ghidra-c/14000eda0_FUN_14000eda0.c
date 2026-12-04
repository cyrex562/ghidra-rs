
void FUN_14000eda0(longlong param_1,undefined4 param_2,undefined8 param_3)

{
  undefined8 uVar1;
  FILE *_File;
  
  switch(param_2) {
  case 0:
    *(undefined8 *)(param_1 + 0x128) = param_3;
    break;
  case 1:
    *(undefined8 *)(param_1 + 0x138) = param_3;
    break;
  case 2:
    *(undefined8 *)(param_1 + 0x130) = param_3;
    break;
  case 3:
    *(undefined8 *)(param_1 + 0x140) = param_3;
    break;
  case 4:
    *(undefined8 *)(param_1 + 0x158) = param_3;
    break;
  case 5:
    *(undefined8 *)(param_1 + 0x160) = param_3;
    break;
  case 6:
    *(undefined8 *)(param_1 + 0x150) = param_3;
    break;
  case 8:
    *(undefined8 *)(param_1 + 0x168) = param_3;
    break;
  case 9:
    *(undefined8 *)(param_1 + 0x170) = param_3;
    break;
  case 10:
    *(undefined8 *)(param_1 + 0x178) = param_3;
    break;
  case 0xb:
    *(undefined8 *)(param_1 + 0x180) = param_3;
    break;
  case 0xc:
    *(undefined8 *)(param_1 + 0x188) = param_3;
    break;
  case 0xd:
    *(undefined8 *)(param_1 + 400) = param_3;
    break;
  case 0xe:
    *(undefined8 *)(param_1 + 0x198) = param_3;
    break;
  case 0xf:
    *(undefined8 *)(param_1 + 0x1a0) = param_3;
    break;
  case 0xfffffffe:
  case 7:
    *(undefined8 *)(param_1 + 0x148) = param_3;
    break;
  case 0xffffffff:
  case 0x10:
    *(undefined8 *)(param_1 + 0x1a8) = param_3;
    break;
  default:
    uVar1 = __acrt_iob_func(2);
    FUN_140035c80(uVar1,"libunwind: %s - %s\n","setReg","unsupported register");
    _File = (FILE *)__acrt_iob_func(2);
    fflush(_File);
                    /* WARNING: Subroutine does not return */
    abort();
  }
  return;
}

