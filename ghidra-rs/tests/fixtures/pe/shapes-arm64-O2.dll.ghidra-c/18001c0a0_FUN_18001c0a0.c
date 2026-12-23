
bool FUN_18001c0a0(ulonglong param_1,uint param_2,ulonglong param_3,uint param_4)

{
  return ~(ulonglong)(param_4 & 0x7fff) < 0xffffffffffff8001 &&
         !CARRY8(~(ulonglong)(param_4 & 0x7fff) + 0x7fff,(ulonglong)(param_3 < 0x8000000000000001))
         || ~(ulonglong)(param_2 & 0x7fff) < 0xffffffffffff8001 &&
            !CARRY8(~(ulonglong)(param_2 & 0x7fff) + 0x7fff,
                    (ulonglong)(param_1 < 0x8000000000000001));
}

