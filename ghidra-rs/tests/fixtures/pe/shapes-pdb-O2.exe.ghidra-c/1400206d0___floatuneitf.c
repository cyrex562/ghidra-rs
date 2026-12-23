
float16 * __cdecl __floatuneitf(float16 *__return_storage_ptr__,uchar *param_1,ulong64 param_2)

{
  short sVar1;
  uint uVar2;
  uint7 uVar3;
  byte bVar4;
  byte bVar5;
  ushort uVar6;
  uint uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  uint uVar10;
  longlong lVar11;
  float16 *__return_storage_ptr___00;
  longlong lVar12;
  ulonglong uVar13;
  bool bVar14;
  float16 local_38;
  
  if (param_1 == (uchar *)0x0) {
    uVar7 = 1;
  }
  else {
    uVar6 = (short)(((int)param_1 + 7U & 0x1fff8) >> 3) - 1;
    sVar1 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> sVar1 == 0; sVar1 = sVar1 + -1) {
      }
    }
    uVar10 = 1 << (0x10 - ((byte)sVar1 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 0x10;
    if (uVar10 < 0x10) {
      uVar7 = uVar10;
    }
  }
  uVar6 = ((short)(((ulonglong)param_1 & 0xffff) >> 3) + 1) -
          (ushort)(((ulonglong)param_1 & 7) == 0);
  uVar7 = -uVar7 & (uVar6 + uVar7) - 1;
  uVar10 = uVar7 & 0xffff;
  uVar9 = (ulonglong)uVar10;
  uVar8 = (ulonglong)(uVar10 >> 2);
  switch(uVar8) {
  case 0:
    break;
  case 1:
    __return_storage_ptr__ =
         __floatunsitf((float16 *)(ulonglong)*(uint *)__return_storage_ptr__,0x40033448);
    break;
  case 2:
    __return_storage_ptr__ = __floatunditf(*(float16 **)__return_storage_ptr__,0x140033448);
    break;
  case 3:
    __return_storage_ptr__ =
         __floatuntitf_x86_64_windows
                   ((float16 *)
                    (*(ulonglong *)((longlong)__return_storage_ptr__ + 4) << 0x20 |
                    (ulonglong)*(uint *)__return_storage_ptr__),
                    *(ulonglong *)((longlong)__return_storage_ptr__ + 4) >> 0x20,
                    (ulonglong)*(uint *)__return_storage_ptr__);
    break;
  case 4:
    __return_storage_ptr__ =
         __floatuntitf_x86_64_windows
                   (*(float16 **)__return_storage_ptr__,
                    *(ulong64 *)((longlong)__return_storage_ptr__ + 8),(ulonglong)uVar6);
    break;
  default:
    if (uVar9 == 0) {
      lVar11 = 0;
    }
    else {
      lVar12 = -1;
      lVar11 = 0;
      do {
        uVar10 = *(uint *)((longlong)__return_storage_ptr__ + lVar12 * 4 + uVar9);
        uVar2 = 0x1f;
        if (uVar10 != 0) {
          for (; uVar10 >> uVar2 == 0; uVar2 = uVar2 - 1) {
          }
        }
        lVar11 = (ulonglong)(uVar2 ^ 0x1f) + lVar11;
      } while ((uVar10 == 0) && (uVar13 = -lVar12, lVar12 = lVar12 + -1, uVar13 != uVar8));
    }
    uVar9 = uVar9 * 8 - lVar11;
    uVar8 = 0;
    if (0x72 < uVar9) {
      uVar8 = uVar9 - 0x73;
    }
    uVar10 = (uint)uVar8 >> 5;
    bVar4 = (byte)uVar8;
    if (uVar10 != 0) {
      uVar9 = 0;
      do {
        if (*(int *)((longlong)__return_storage_ptr__ + uVar9) != 0) {
          bVar14 = true;
          goto LAB_14002085b;
        }
        uVar9 = uVar9 + 4;
      } while (uVar10 * 4 != uVar9);
    }
    bVar14 = (*(uint *)((longlong)__return_storage_ptr__ + (ulonglong)uVar10 * 4) &
             ~(-1 << (bVar4 & 0x1f))) != 0;
LAB_14002085b:
    if ((short)uVar7 == 0) {
      __return_storage_ptr__ = (float16 *)0x1;
    }
    uVar9 = uVar8 >> 3;
    uVar7 = *(uint *)((longlong)__return_storage_ptr__ + uVar9 + 6);
    uVar3 = CONCAT25(*(undefined2 *)((longlong)__return_storage_ptr__ + uVar9 + 0xd),
                     CONCAT14(*(undefined1 *)((longlong)__return_storage_ptr__ + uVar9 + 0xc),
                              uVar7 >> 0x10 |
                              (uint)*(ushort *)((longlong)__return_storage_ptr__ + uVar9 + 10) <<
                              0x10));
    bVar5 = bVar4 & 7;
    uVar13 = (ulonglong)(uVar3 >> bVar5);
    if (5 < bVar5) {
      uVar13 = uVar13 | (ulonglong)*(byte *)((longlong)__return_storage_ptr__ + uVar9 + 0xf) <<
                        (0x73 - (bVar4 + 3 & 7) & 0x3f);
    }
    __return_storage_ptr___00 =
         (float16 *)
         (((ulonglong)uVar7 << 0x30 |
          (ulonglong)
          CONCAT42(*(undefined4 *)((longlong)__return_storage_ptr__ + uVar9 + 2),
                   *(undefined2 *)((longlong)__return_storage_ptr__ + uVar9))) >> bVar5 |
          (ulonglong)uVar3 << 0x40 - bVar5 | (ulonglong)bVar14);
    __floatuntitf_x86_64_windows
              (__return_storage_ptr___00,uVar13 & 0x7ffffffffffff,(ulong64)__return_storage_ptr___00
              );
    __return_storage_ptr__ =
         ldexp__func_50(&local_38,(float16 *)(uVar8 & 0xffffffff),(int)__return_storage_ptr___00);
  }
  return __return_storage_ptr__;
}

