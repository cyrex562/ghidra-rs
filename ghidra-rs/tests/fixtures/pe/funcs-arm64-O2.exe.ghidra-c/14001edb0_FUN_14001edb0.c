
void FUN_14001edb0(ulonglong *param_1,ulonglong param_2,ulonglong param_3,uint param_4)

{
  ulonglong *puVar1;
  byte bVar2;
  bool bVar3;
  uint uVar4;
  undefined4 uVar5;
  ulonglong uVar6;
  uint uVar7;
  undefined4 uVar8;
  ulonglong uVar9;
  ushort *puVar10;
  ulonglong uVar11;
  ushort local_20 [4];
  ushort local_18 [4];
  
  puVar10 = local_20;
  uVar4 = 1;
  if ((param_2 != 0) &&
     (uVar7 = 1 << (ulonglong)
                   (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar4 = uVar7 & 0x1ffff, (uVar7 & 0x1fff0) != 0)) {
    uVar4 = 0x10;
  }
  uVar7 = (uint)param_2 >> 3 & 0x1fff;
  local_20[0] = (ushort)param_4;
  if ((param_2 & 7) != 0) {
    uVar7 = uVar7 + 1;
  }
  uVar4 = (uVar7 + uVar4) - 1 & -uVar4;
  uVar7 = uVar4 >> 2 & 0x3fff;
  if (uVar7 < 2) {
    if (uVar7 == 0) {
      return;
    }
    if (uVar7 == 1) {
      uVar5 = 0;
      if ((-1 < (short)local_20[0]) && (0x3ffe < (local_20[0] & 0x7fff))) {
        if (0x401e < (local_20[0] & 0x7fff)) {
          *(undefined4 *)param_1 = 0xffffffff;
          return;
        }
        uVar5 = 0;
        if ((0x3eU - (int)(short)local_20[0] & 0x40) == 0) {
          uVar5 = (int)(param_3 >> ((ulonglong)(0x3eU - (int)(short)local_20[0] & 0x7f) & 0x3f));
        }
      }
      *(undefined4 *)param_1 = uVar5;
      return;
    }
  }
  else {
    if (uVar7 == 2) {
      uVar6 = 0;
      if ((-1 < (short)local_20[0]) && (uVar4 = param_4 & 0x7fff, 0x3ffe < uVar4)) {
        if (0x3f < uVar4 - 0x3fff) {
          *param_1 = 0xffffffffffffffff;
          return;
        }
        uVar11 = 0;
        if ((0x3e - uVar4 & 0x40) == 0) {
          uVar11 = param_3 >> ((ulonglong)(0x3e - uVar4 & 0x7f) & 0x3f);
        }
        uVar6 = param_3;
        if (uVar4 - 0x3fff != 0x3f) {
          uVar6 = uVar11;
        }
      }
      *param_1 = uVar6;
      return;
    }
    if (uVar7 == 3) {
      uVar6 = 0;
      if ((short)local_20[0] < 0) {
        uVar8 = 0;
        uVar5 = 0;
      }
      else {
        uVar4 = param_4 & 0x7fff;
        uVar5 = 0;
        uVar8 = 0;
        if (0x3ffe < uVar4) {
          if (uVar4 < 0x407f) {
            if (uVar4 < 0x403e) {
              uVar5 = 0;
              uVar6 = 0;
              if ((0x3e - uVar4 & 0x40) == 0) {
                uVar6 = param_3 >> ((ulonglong)(0x3e - uVar4 & 0x7f) & 0x3f);
              }
              uVar8 = (undefined4)(uVar6 >> 0x20);
            }
            else {
              uVar4 = uVar4 + 0x42;
              uVar9 = param_3 << ((ulonglong)(uVar4 & 0x7f) & 0x3f);
              uVar11 = uVar9;
              uVar6 = 0;
              if ((uVar4 & 0x40) == 0) {
                uVar11 = (param_3 >> 1) >> ((ulonglong)~uVar4 & 0x3f);
                uVar6 = uVar9;
              }
              uVar5 = (undefined4)uVar11;
              uVar8 = (undefined4)(uVar6 >> 0x20);
              uVar6 = uVar6 & 0xffffffff;
            }
          }
          else {
            uVar6 = 0xffffffff;
            uVar8 = 0xffffffff;
            uVar5 = 0xffffffff;
          }
        }
      }
      *(int *)param_1 = (int)uVar6;
      *(undefined4 *)((longlong)param_1 + 4) = uVar8;
      *(undefined4 *)(param_1 + 1) = uVar5;
      return;
    }
    if (uVar7 == 4) {
      uVar11 = 0;
      uVar6 = 0;
      if ((short)local_20[0] < 0) {
        uVar5 = 0;
      }
      else {
        uVar4 = param_4 & 0x7fff;
        uVar5 = 0;
        if (0x3ffe < uVar4) {
          if (uVar4 < 0x407f) {
            if (uVar4 < 0x403e) {
              uVar6 = 0;
              if ((0x3e - uVar4 & 0x40) == 0) {
                uVar6 = param_3 >> ((ulonglong)(0x3e - uVar4 & 0x7f) & 0x3f);
              }
              uVar5 = (undefined4)(uVar6 >> 0x20);
            }
            else {
              uVar4 = uVar4 + 0x42;
              uVar9 = param_3 << ((ulonglong)(uVar4 & 0x7f) & 0x3f);
              bVar3 = (uVar4 & 0x40) == 0;
              uVar11 = uVar9;
              if (bVar3) {
                uVar11 = (param_3 >> 1) >> ((ulonglong)~uVar4 & 0x3f);
              }
              uVar6 = 0;
              if (bVar3) {
                uVar6 = uVar9;
              }
              uVar5 = (undefined4)(uVar6 >> 0x20);
            }
          }
          else {
            uVar11 = 0xffffffffffffffff;
            uVar6 = 0xffffffff;
            uVar5 = 0xffffffff;
          }
        }
      }
      *(int *)param_1 = (int)uVar6;
      *(undefined4 *)((longlong)param_1 + 4) = uVar5;
      param_1[1] = uVar11;
      return;
    }
  }
  uVar6 = (ulonglong)uVar4 & 0xffff;
  if ((param_4 & 0x7fff) - 1 < 0x7ffe) {
    uVar7 = param_4 & 0x7fff;
    uVar4 = uVar7;
    if (uVar7 < 0x403f) {
      uVar4 = 0x403e;
    }
    uVar4 = uVar4 + 0x7fffbfc2 & 0x7fffffff;
    if (0x403e < uVar7) {
      puVar10 = local_18;
      local_18[0] = local_20[0] & 0x8000 | 0x403e;
    }
  }
  else {
    uVar4 = 0;
  }
  uVar11 = 0;
  if ((-1 < (short)*puVar10) && (uVar7 = *puVar10 & 0x7fff, 0x3ffe < uVar7)) {
    if (uVar7 - 0x3fff < 0x40) {
      uVar9 = 0;
      if ((0x3e - uVar7 & 0x40) == 0) {
        uVar9 = param_3 >> ((ulonglong)(0x3e - uVar7 & 0x7f) & 0x3f);
      }
      uVar11 = param_3;
      if (uVar7 - 0x3fff != 0x3f) {
        uVar11 = uVar9;
      }
    }
    else {
      uVar11 = 0xffffffffffffffff;
    }
  }
  if ((int)uVar6 == 0) {
    puVar1 = (ulonglong *)((ulonglong)(uVar4 >> 3) + 1);
    bVar2 = *(byte *)puVar1;
  }
  else {
    uVar9 = 0;
    do {
      *(undefined4 *)((longlong)param_1 + uVar9) = 0;
      uVar9 = uVar9 + 4;
    } while (uVar6 != uVar9);
    puVar1 = (ulonglong *)((longlong)param_1 + (ulonglong)(uVar4 >> 3));
    bVar2 = (byte)*puVar1;
  }
  uVar7 = -1 << ((ulonglong)uVar4 & 7);
  if ((uVar4 & 7) != 0) {
    *(byte *)(puVar1 + 1) =
         (byte)puVar1[1] & (byte)uVar7 | (byte)(uVar11 >> ((ulonglong)-(uVar4 & 7) & 0x3f));
  }
  uVar11 = uVar11 << ((ulonglong)uVar4 & 7);
  *puVar1 = uVar11 & 0xffffffffffffff00 |
            (ulonglong)((uint)bVar2 & (uVar7 ^ 0xffffffff) | (uint)uVar11) & 0xff;
  return;
}

