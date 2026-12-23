
compiler_rt_f80__struct_2_Abi
__fmodx(compiler_rt_f80__struct_2_Abi *param_1,compiler_rt_f80__struct_2_Abi *param_2)

{
  int iVar1;
  uint uVar2;
  compiler_rt_f80__struct_2_Abi *in_x2;
  ulonglong in_x3;
  uint uVar3;
  uint uVar4;
  undefined8 *puVar5;
  uint uVar6;
  compiler_rt_f80__struct_2_Abi *pcVar7;
  ulonglong uVar8;
  compiler_rt_f80__struct_2_Abi *pcVar9;
  ulonglong uVar10;
  longlong lVar11;
  compiler_rt_f80__struct_2_Abi cVar12;
  undefined8 uStack_50;
  undefined2 local_48;
  
  puVar5 = &uStack_50;
  uVar6 = (uint)in_x3 & 0x7fff;
  uVar8 = in_x3 & 0x7fff;
  if ((((uVar6 == 0x7fff) && (in_x2 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000)) ||
      ((uVar8 != 0 || in_x2 != (compiler_rt_f80__struct_2_Abi *)0x0 &&
       ((in_x2 != (compiler_rt_f80__struct_2_Abi *)0x0 || ((in_x3 & 0xffff) != 0)))))) &&
     (in_x2 == (compiler_rt_f80__struct_2_Abi *)0x8000000000000000 || uVar8 != 0x7fff)) {
    uVar2 = (uint)param_2;
    uVar4 = uVar2 & 0x7fff;
    if (uVar4 != 0x7fff) {
      uVar10 = (ulonglong)param_2 & 0x7fff;
      uVar3 = uVar2 & 0xffff;
      if (CARRY8(uVar8,~uVar10) || CARRY8(uVar8 + ~uVar10,(ulonglong)(param_1 <= in_x2))) {
        if (uVar8 != uVar10 || in_x2 != param_1) goto LAB_140012894;
      }
      else {
        if (((ulonglong)param_2 & 0x7fff) == 0) {
          uVar10 = (ulonglong)param_1 >> 0x10 | uVar10 << 0x30;
          iVar1 = (int)LZCOUNT(uVar10);
          if (uVar10 == 0) {
            iVar1 = (int)LZCOUNT((longlong)param_1 << 0x30) + 0x40;
          }
          uVar4 = iVar1 + 0x70;
          pcVar7 = (compiler_rt_f80__struct_2_Abi *)0x0;
          if ((uVar4 & 0x40) == 0) {
            pcVar7 = (compiler_rt_f80__struct_2_Abi *)
                     ((longlong)param_1 << ((ulonglong)uVar4 & 0x3f));
          }
          uVar4 = 1 - (uVar4 & 0x7f);
          if ((in_x3 & 0x7fff) == 0) goto LAB_140012900;
LAB_1400127d0:
          if ((int)uVar6 < (int)uVar4) goto LAB_1400127d8;
LAB_14001293c:
          pcVar9 = (compiler_rt_f80__struct_2_Abi *)((longlong)pcVar7 - (longlong)in_x2);
          lVar11 = -(ulonglong)(pcVar7 < in_x2);
          uVar6 = uVar4;
        }
        else {
          pcVar7 = param_1;
          if ((in_x3 & 0x7fff) != 0) goto LAB_1400127d0;
LAB_140012900:
          iVar1 = (int)LZCOUNT(uVar8);
          if (uVar8 == 0) {
            iVar1 = (int)LZCOUNT(in_x2) + 0x40;
          }
          uVar6 = iVar1 + 0x40;
          pcVar9 = (compiler_rt_f80__struct_2_Abi *)((longlong)in_x2 << ((ulonglong)uVar6 & 0x3f));
          in_x2 = (compiler_rt_f80__struct_2_Abi *)0x0;
          if ((uVar6 & 0x40) == 0) {
            in_x2 = pcVar9;
          }
          uVar6 = 1 - (uVar6 & 0x7f);
          if ((int)uVar4 <= (int)uVar6) goto LAB_14001293c;
LAB_1400127d8:
          uVar8 = 0;
          do {
            while( true ) {
              uVar10 = (longlong)pcVar7 - (longlong)in_x2;
              lVar11 = uVar8 - (pcVar7 < in_x2);
              if (lVar11 < 0) break;
              if (lVar11 == 0 && uVar10 == 0) goto LAB_1400129a0;
              uVar8 = uVar10 >> 0x3f | lVar11 * 2;
              uVar4 = uVar4 - 1;
              pcVar7 = (compiler_rt_f80__struct_2_Abi *)(uVar10 * 2);
              if ((int)uVar4 <= (int)uVar6) goto LAB_14001281c;
            }
            uVar8 = (ulonglong)pcVar7 >> 0x3f | uVar8 << 1;
            uVar4 = uVar4 - 1;
            pcVar7 = (compiler_rt_f80__struct_2_Abi *)((longlong)pcVar7 << 1);
          } while ((int)uVar6 < (int)uVar4);
LAB_14001281c:
          pcVar9 = (compiler_rt_f80__struct_2_Abi *)((longlong)pcVar7 - (longlong)in_x2);
          lVar11 = uVar8 - (pcVar7 < in_x2);
        }
        if ((lVar11 < 0) ||
           (pcVar7 = pcVar9, lVar11 != 0 || pcVar9 != (compiler_rt_f80__struct_2_Abi *)0x0)) {
          pcVar9 = pcVar7;
          if (-1 < (longlong)pcVar7) {
            do {
              pcVar7 = (compiler_rt_f80__struct_2_Abi *)((longlong)pcVar9 << 1);
              uVar6 = uVar6 - 1;
              uVar8 = (ulonglong)pcVar9 & 0x7fffffffffffffff;
              pcVar9 = pcVar7;
            } while (uVar8 >> 0x3e == 0);
          }
          uVar3 = uVar2 & 0x8000 | uVar6;
          param_1 = pcVar7;
          if ((int)uVar6 < 1) {
            uVar3 = uVar2 & 0x8000;
            param_1 = (compiler_rt_f80__struct_2_Abi *)
                      ((ulonglong)pcVar7 >> ((ulonglong)(1 - uVar6) & 0x3f));
          }
          if ((int)uVar6 < -0x3f) {
            param_1 = (compiler_rt_f80__struct_2_Abi *)0x0;
            uVar3 = uVar2 & 0x8000;
          }
          goto LAB_140012894;
        }
      }
LAB_1400129a0:
      uVar8 = ~(ulonglong)(uVar2 & 0x7fff);
      if (0xffffffffffff8000 < uVar8 ||
          CARRY8(uVar8 + 0x7fff,
                 (ulonglong)(param_1 < (compiler_rt_f80__struct_2_Abi *)0x8000000000000001))) {
        if ((ulonglong)(uVar2 & 0x7fff) != 0x7fff ||
            param_1 != (compiler_rt_f80__struct_2_Abi *)0x8000000000000000) {
          param_1 = (compiler_rt_f80__struct_2_Abi *)0x0;
          uVar3 = uVar2 & 0x8000;
          goto LAB_1400129f4;
        }
        puVar5 = &DAT_14002c340;
        param_1 = (compiler_rt_f80__struct_2_Abi *)0xc000000000000000;
      }
      else {
        param_1 = (compiler_rt_f80__struct_2_Abi *)((ulonglong)param_1 | 0x4000000000000000);
LAB_1400129f4:
        local_48 = (short)uVar3;
      }
      uVar3 = (uint)*(ushort *)(puVar5 + 1);
      goto LAB_140012894;
    }
  }
  cVar12 = __mulxf3(param_1,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_2 & 0xffff));
  __mulxf3(param_1,(compiler_rt_f80__struct_2_Abi *)((ulonglong)param_2 & 0xffff));
  cVar12 = __divxf3((compiler_rt_f80__struct_2_Abi *)cVar12.mantissa,cVar12._8_8_);
  param_1 = (compiler_rt_f80__struct_2_Abi *)cVar12.mantissa;
  uVar3 = cVar12._8_4_ & 0xffff;
LAB_140012894:
  cVar12._8_4_ = uVar3;
  cVar12.mantissa = (ulong64)param_1;
  cVar12._12_4_ = 0;
  return cVar12;
}

