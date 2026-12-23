
undefined1 __fixunsxfei(uchar *param_1,ulong64 param_2,compiler_rt_f80__struct_2_Abi *param_3)

{
  uchar *puVar1;
  ulonglong *puVar2;
  compiler_rt_f80__struct_2_Abi *pcVar3;
  byte bVar4;
  bool bVar5;
  uint in_w3;
  uint uVar6;
  undefined4 uVar7;
  int iVar8;
  ulonglong uVar9;
  uint uVar10;
  undefined4 uVar11;
  compiler_rt_f80__struct_2_Abi *pcVar12;
  ulonglong uVar13;
  ushort *puVar14;
  ulonglong uVar15;
  ushort local_20 [4];
  ushort local_18 [4];
  
  puVar14 = local_20;
  uVar6 = 1;
  if ((param_2 != 0) &&
     (uVar10 = 1 << (ulonglong)
                    (0x20U - (int)LZCOUNT(((uint)param_2 + 7 >> 3 & 0x3fff) - 1 & 0xffff) & 0x1f),
     uVar6 = uVar10 & 0x1ffff, (uVar10 & 0x1fff0) != 0)) {
    uVar6 = 0x10;
  }
  uVar10 = (uint)param_2 >> 3 & 0x1fff;
  local_20[0] = (ushort)in_w3;
  if ((param_2 & 7) != 0) {
    uVar10 = uVar10 + 1;
  }
  uVar6 = (uVar10 + uVar6) - 1 & -uVar6;
  uVar10 = uVar6 >> 2 & 0x3fff;
  if (uVar10 < 2) {
    if (uVar10 == 0) goto LAB_14001fb04;
    if (uVar10 == 1) {
      uVar7 = 0;
      if ((-1 < (short)local_20[0]) && (0x3ffe < (local_20[0] & 0x7fff))) {
        if (0x401e < (local_20[0] & 0x7fff)) {
          param_1[0] = 0xff;
          param_1[1] = 0xff;
          param_1[2] = 0xff;
          param_1[3] = 0xff;
          goto LAB_14001fb04;
        }
        uVar7 = 0;
        if ((0x3eU - (int)(short)local_20[0] & 0x40) == 0) {
          uVar7 = (int)((ulonglong)param_3 >>
                       ((ulonglong)(0x3eU - (int)(short)local_20[0] & 0x7f) & 0x3f));
        }
      }
      *(undefined4 *)param_1 = uVar7;
      goto LAB_14001fb04;
    }
  }
  else {
    if (uVar10 == 2) {
      pcVar12 = (compiler_rt_f80__struct_2_Abi *)0x0;
      if ((-1 < (short)local_20[0]) && (uVar6 = in_w3 & 0x7fff, 0x3ffe < uVar6)) {
        if (0x3f < uVar6 - 0x3fff) {
          param_1[0] = 0xff;
          param_1[1] = 0xff;
          param_1[2] = 0xff;
          param_1[3] = 0xff;
          param_1[4] = 0xff;
          param_1[5] = 0xff;
          param_1[6] = 0xff;
          param_1[7] = 0xff;
          goto LAB_14001fb04;
        }
        pcVar3 = (compiler_rt_f80__struct_2_Abi *)0x0;
        if ((0x3e - uVar6 & 0x40) == 0) {
          pcVar3 = (compiler_rt_f80__struct_2_Abi *)
                   ((ulonglong)param_3 >> ((ulonglong)(0x3e - uVar6 & 0x7f) & 0x3f));
        }
        pcVar12 = param_3;
        if (uVar6 - 0x3fff != 0x3f) {
          pcVar12 = pcVar3;
        }
      }
      *(compiler_rt_f80__struct_2_Abi **)param_1 = pcVar12;
      goto LAB_14001fb04;
    }
    if (uVar10 == 3) {
      uVar9 = 0;
      if ((short)local_20[0] < 0) {
        uVar11 = 0;
        uVar7 = 0;
      }
      else {
        uVar6 = in_w3 & 0x7fff;
        uVar7 = 0;
        uVar11 = 0;
        if (0x3ffe < uVar6) {
          if (uVar6 < 0x407f) {
            if (uVar6 < 0x403e) {
              uVar7 = 0;
              uVar9 = 0;
              if ((0x3e - uVar6 & 0x40) == 0) {
                uVar9 = (ulonglong)param_3 >> ((ulonglong)(0x3e - uVar6 & 0x7f) & 0x3f);
              }
              uVar11 = (undefined4)(uVar9 >> 0x20);
            }
            else {
              uVar6 = uVar6 + 0x42;
              uVar13 = (longlong)param_3 << ((ulonglong)(uVar6 & 0x7f) & 0x3f);
              uVar15 = uVar13;
              uVar9 = 0;
              if ((uVar6 & 0x40) == 0) {
                uVar15 = ((ulonglong)param_3 >> 1) >> ((ulonglong)~uVar6 & 0x3f);
                uVar9 = uVar13;
              }
              uVar7 = (undefined4)uVar15;
              uVar11 = (undefined4)(uVar9 >> 0x20);
              uVar9 = uVar9 & 0xffffffff;
            }
          }
          else {
            uVar9 = 0xffffffff;
            uVar11 = 0xffffffff;
            uVar7 = 0xffffffff;
          }
        }
      }
      *(int *)param_1 = (int)uVar9;
      *(undefined4 *)(param_1 + 4) = uVar11;
      *(undefined4 *)(param_1 + 8) = uVar7;
      goto LAB_14001fb04;
    }
    if (uVar10 == 4) {
      uVar15 = 0;
      uVar9 = 0;
      if ((short)local_20[0] < 0) {
        uVar7 = 0;
      }
      else {
        uVar6 = in_w3 & 0x7fff;
        uVar7 = 0;
        if (0x3ffe < uVar6) {
          if (uVar6 < 0x407f) {
            if (uVar6 < 0x403e) {
              uVar9 = 0;
              if ((0x3e - uVar6 & 0x40) == 0) {
                uVar9 = (ulonglong)param_3 >> ((ulonglong)(0x3e - uVar6 & 0x7f) & 0x3f);
              }
              uVar7 = (undefined4)(uVar9 >> 0x20);
            }
            else {
              uVar6 = uVar6 + 0x42;
              uVar13 = (longlong)param_3 << ((ulonglong)(uVar6 & 0x7f) & 0x3f);
              bVar5 = (uVar6 & 0x40) == 0;
              uVar15 = uVar13;
              if (bVar5) {
                uVar15 = ((ulonglong)param_3 >> 1) >> ((ulonglong)~uVar6 & 0x3f);
              }
              uVar9 = 0;
              if (bVar5) {
                uVar9 = uVar13;
              }
              uVar7 = (undefined4)(uVar9 >> 0x20);
            }
          }
          else {
            uVar15 = 0xffffffffffffffff;
            uVar9 = 0xffffffff;
            uVar7 = 0xffffffff;
          }
        }
      }
      *(int *)param_1 = (int)uVar9;
      *(undefined4 *)(param_1 + 4) = uVar7;
      *(ulonglong *)(param_1 + 8) = uVar15;
      goto LAB_14001fb04;
    }
  }
  uVar9 = (ulonglong)uVar6 & 0xffff;
  if ((in_w3 & 0x7fff) - 1 < 0x7ffe) {
    uVar10 = in_w3 & 0x7fff;
    uVar6 = uVar10;
    if (uVar10 < 0x403f) {
      uVar6 = 0x403e;
    }
    uVar6 = uVar6 + 0x7fffbfc2 & 0x7fffffff;
    if (0x403e < uVar10) {
      puVar14 = local_18;
      local_18[0] = local_20[0] & 0x8000 | 0x403e;
    }
  }
  else {
    uVar6 = 0;
  }
  pcVar12 = (compiler_rt_f80__struct_2_Abi *)0x0;
  iVar8 = (int)uVar9;
  if (((short)*puVar14 < 0) || (uVar10 = *puVar14 & 0x7fff, uVar10 < 0x3fff)) {
LAB_14001f92c:
    if (iVar8 != 0) goto LAB_14001f930;
LAB_14001fa68:
    param_1 = (uchar *)0x1;
    puVar2 = (ulonglong *)((ulonglong)(uVar6 >> 3) + 1);
    bVar4 = *(byte *)puVar2;
  }
  else {
    if (0x3f < uVar10 - 0x3fff) {
      pcVar12 = (compiler_rt_f80__struct_2_Abi *)0xffffffffffffffff;
      goto LAB_14001f92c;
    }
    pcVar3 = (compiler_rt_f80__struct_2_Abi *)0x0;
    if ((0x3e - uVar10 & 0x40) == 0) {
      pcVar3 = (compiler_rt_f80__struct_2_Abi *)
               ((ulonglong)param_3 >> ((ulonglong)(0x3e - uVar10 & 0x7f) & 0x3f));
    }
    pcVar12 = param_3;
    if (uVar10 - 0x3fff != 0x3f) {
      pcVar12 = pcVar3;
    }
    if (iVar8 == 0) goto LAB_14001fa68;
LAB_14001f930:
    uVar15 = 0;
    do {
      puVar1 = param_1 + uVar15;
      puVar1[0] = '\0';
      puVar1[1] = '\0';
      puVar1[2] = '\0';
      puVar1[3] = '\0';
      uVar15 = uVar15 + 4;
    } while (uVar9 != uVar15);
    puVar2 = (ulonglong *)(param_1 + (uVar6 >> 3));
    bVar4 = (byte)*puVar2;
  }
  uVar10 = -1 << ((ulonglong)uVar6 & 7);
  if ((uVar6 & 7) != 0) {
    *(byte *)(puVar2 + 1) =
         (byte)puVar2[1] & (byte)uVar10 |
         (byte)((ulonglong)pcVar12 >> ((ulonglong)-(uVar6 & 7) & 0x3f));
  }
  uVar9 = (longlong)pcVar12 << ((ulonglong)uVar6 & 7);
  *puVar2 = uVar9 & 0xffffffffffffff00 |
            (ulonglong)((uint)bVar4 & (uVar10 ^ 0xffffffff) | (uint)uVar9) & 0xff;
LAB_14001fb04:
  return (char)param_1;
}

