
i64 imaxabs(i64 a)

{
  ulonglong in_r3;
  ulonglong in_r4;
  ulonglong uVar1;
  
  uVar1 = (ulonglong)((int)in_r3 >> 0x1f);
  return CONCAT44((int)((in_r3 ^ uVar1) - (uVar1 + ((in_r4 ^ uVar1) < uVar1))),
                  (int)((in_r4 ^ uVar1) - uVar1));
}

