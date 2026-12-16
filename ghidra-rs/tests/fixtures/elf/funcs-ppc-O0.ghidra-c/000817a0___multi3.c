
i128 * __multi3(i128 *__return_storage_ptr__,i128 *a,i128 *b)

{
  ulonglong uVar1;
  ulonglong unaff_100000c0;
  ulonglong unaff_100000c8;
  ulonglong uVar2;
  ulonglong uVar3;
  uint in__r6;
  ulonglong uVar4;
  int in__r7;
  uint in__r8;
  int in__r9;
  uint in__r10;
  
                    /* Unresolved local var: compiler_rt.HalveInt(i128,false) r@[???]
                       Unresolved local var: u64 t@[???]
                       Unresolved local var: u64 lower_mask@[???] */
  uVar1 = (ulonglong)in__r10 * (unaff_100000c8 & 0xffffffff) >> 0x20;
  uVar2 = ((ulonglong)in__r10 * ZEXT48(b) >> 0x20) +
          (ulonglong)CARRY8(uVar1,(longlong)(int)in__r10 * (longlong)(int)b);
  uVar4 = (longlong)(int)in__r8 * (longlong)(int)in__r6 + (longlong)(int)a * (longlong)(int)in__r10;
  uVar3 = uVar4 + (longlong)in__r9 * (longlong)(int)b;
  return (i128 *)((int)((ulonglong)in__r8 * (ulonglong)in__r6 >> 0x20) + in__r8 * (int)b +
                  in__r7 * in__r6 +
                  (int)(ZEXT48(a) * (ulonglong)in__r10 >> 0x20) + (int)a * in__r9 +
                  (int)__return_storage_ptr__ * in__r10 +
                  (uint)CARRY8((longlong)(int)in__r8 * (longlong)(int)in__r6,
                               (longlong)(int)a * (longlong)(int)in__r10) +
                  (int)((unaff_100000c0 & 0xffffffff) * ZEXT48(b) >> 0x20) +
                  (uint)CARRY8(uVar4,(longlong)in__r9 * (longlong)(int)b) +
                  (uint)CARRY8(uVar3,uVar2) +
                 (uint)CARRY8(uVar3 + uVar2,
                              ((unaff_100000c0 & 0xffffffff) * (unaff_100000c8 & 0xffffffff) >> 0x20
                              ) + (ulonglong)
                                  CARRY8(uVar1 + (longlong)(int)in__r10 * (longlong)(int)b,
                                         (longlong)in__r9 * (longlong)(int)in__r6)));
}

