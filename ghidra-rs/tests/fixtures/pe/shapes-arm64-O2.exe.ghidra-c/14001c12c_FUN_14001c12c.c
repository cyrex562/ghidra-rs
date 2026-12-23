
bool FUN_14001c12c(longlong param_1,ulonglong param_2,longlong param_3,ulonglong param_4)

{
  return ~(param_4 & 0x7fffffffffffffff) < 0x8001000000000000 &&
         !CARRY8(~(param_4 & 0x7fffffffffffffff) + 0x7fff000000000000,(ulonglong)(param_3 == 0)) ||
         ~(param_2 & 0x7fffffffffffffff) < 0x8001000000000000 &&
         !CARRY8(~(param_2 & 0x7fffffffffffffff) + 0x7fff000000000000,(ulonglong)(param_1 == 0));
}

