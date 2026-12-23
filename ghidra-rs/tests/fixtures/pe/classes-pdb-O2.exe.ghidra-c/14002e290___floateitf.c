
float16 * __cdecl __floateitf(float16 *__return_storage_ptr__,uchar *param_1,ulong64 param_2)

{
  uint uVar1;
  short sVar2;
  uint uVar3;
  byte bVar4;
  byte bVar5;
  ushort uVar6;
  uint uVar7;
  longlong lVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  int iVar12;
  ulonglong uVar13;
  uint7 uVar14;
  ulonglong uVar15;
  ulonglong uVar16;
  ulonglong uVar17;
  undefined8 local_68;
  undefined8 uStack_60;
  float16 local_58;
  ulong128 *local_48;
  longlong local_40;
  ulong128 *local_38;
  longlong local_30;
  
  if (param_1 == (uchar *)0x0) {
    uVar7 = 1;
  }
  else {
    uVar6 = (short)(((int)param_1 + 7U & 0x1fff8) >> 3) - 1;
    sVar2 = 0xf;
    if (uVar6 != 0) {
      for (; uVar6 >> sVar2 == 0; sVar2 = sVar2 + -1) {
      }
    }
    uVar10 = 1 << (0x10 - ((byte)sVar2 ^ 0xf) & 0x1f) & 0x1ffff;
    uVar7 = 0x10;
    if (uVar10 < 0x10) {
      uVar7 = uVar10;
    }
  }
  uVar7 = -uVar7 & ((ushort)(((short)(((ulonglong)param_1 & 0xffff) >> 3) + 1) -
                            (ushort)(((ulonglong)param_1 & 7) == 0)) + uVar7) - 1;
  uVar10 = uVar7 & 0xffff;
  uVar15 = (ulonglong)(uVar10 >> 2);
  switch(uVar15) {
  case 0:
    break;
  case 1:
    __return_storage_ptr__ =
         __floatsitf((float16 *)(ulonglong)*(uint *)__return_storage_ptr__,0x4006022c);
    break;
  case 2:
    __return_storage_ptr__ = __floatditf(*(float16 **)__return_storage_ptr__,0x14006022c);
    break;
  case 3:
    local_48 = (ulong128 *)
               (*(longlong *)((longlong)__return_storage_ptr__ + 4) << 0x20 |
               (ulonglong)*(uint *)__return_storage_ptr__);
    local_40 = *(longlong *)((longlong)__return_storage_ptr__ + 4) >> 0x20;
    __return_storage_ptr__ = __floattitf((float16 *)&local_48,local_48);
    break;
  case 4:
    local_68 = *(undefined8 *)__return_storage_ptr__;
    uStack_60 = *(undefined8 *)((longlong)__return_storage_ptr__ + 8);
    __return_storage_ptr__ =
         __floattitf((float16 *)&local_68,(ulong128 *)&switchD_14002e324::switchdataD_14006022c);
    break;
  default:
    if ((ulonglong)uVar10 == 0) {
      lVar8 = 0;
    }
    else {
      uVar11 = *(int *)((longlong)__return_storage_ptr__ + uVar15 * 4 + -4) >> 0x1f;
      lVar8 = 0;
      do {
        uVar15 = uVar15 - 1;
        uVar1 = *(uint *)((longlong)__return_storage_ptr__ + uVar15 * 4);
        uVar9 = uVar1 ^ uVar11;
        uVar3 = 0x1f;
        if (uVar9 != 0) {
          for (; uVar9 >> uVar3 == 0; uVar3 = uVar3 - 1) {
          }
        }
        lVar8 = (ulonglong)(uVar3 ^ 0x1f) + lVar8;
      } while ((uVar1 == uVar11) && (uVar15 != 0));
    }
    uVar13 = ((ulonglong)uVar10 * 8 + 1) - lVar8;
    uVar15 = 0;
    if (0x73 < uVar13) {
      uVar15 = uVar13 - 0x74;
    }
    uVar13 = uVar15 >> 5;
    uVar14 = (uint7)(uVar15 >> 0xd);
    bVar4 = (byte)uVar15;
    if (uVar13 != 0) {
      lVar8 = 0;
      do {
        if (*(int *)((longlong)__return_storage_ptr__ + lVar8) != 0) {
          uVar13 = CONCAT71(uVar14,1);
          goto LAB_14002e42b;
        }
        lVar8 = lVar8 + 4;
      } while (uVar13 * 4 != lVar8);
    }
    uVar13 = CONCAT71(uVar14,(*(uint *)((longlong)__return_storage_ptr__ + uVar13 * 4) &
                             ~(-1 << (bVar4 & 0x1f))) != 0);
LAB_14002e42b:
    iVar12 = (int)uVar13;
    if ((short)uVar7 == 0) {
      __return_storage_ptr__ = (float16 *)0x1;
    }
    uVar16 = uVar15 >> 3;
    uVar7 = *(uint *)((longlong)__return_storage_ptr__ + uVar16 + 6);
    uVar14 = CONCAT25(*(undefined2 *)((longlong)__return_storage_ptr__ + uVar16 + 0xd),
                      CONCAT14(*(undefined1 *)((longlong)__return_storage_ptr__ + uVar16 + 0xc),
                               uVar7 >> 0x10 |
                               (uint)*(ushort *)((longlong)__return_storage_ptr__ + uVar16 + 10) <<
                               0x10));
    bVar5 = bVar4 & 7;
    uVar17 = (ulonglong)(uVar14 >> bVar5);
    if (4 < bVar5) {
      uVar17 = uVar17 | (ulonglong)*(byte *)((longlong)__return_storage_ptr__ + uVar16 + 0xf) <<
                        (0x74 - (bVar4 & 3) & 0x3f);
    }
    local_38 = (ulong128 *)
               (((ulonglong)uVar7 << 0x30 |
                (ulonglong)
                CONCAT42(*(undefined4 *)((longlong)__return_storage_ptr__ + uVar16 + 2),
                         *(undefined2 *)((longlong)__return_storage_ptr__ + uVar16))) >> bVar5 |
                (ulonglong)uVar14 << 0x40 - bVar5 | uVar13 & 0xff);
    local_30 = (longlong)(uVar17 << 0xc) >> 0xc;
    __floattitf((float16 *)&local_38,local_38);
    __return_storage_ptr__ = ldexp__func_50(&local_58,(float16 *)(uVar15 & 0xffffffff),iVar12);
  }
  return __return_storage_ptr__;
}

