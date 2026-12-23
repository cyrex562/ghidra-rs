
longlong * FUN_140053d60(longlong param_1,byte *param_2)

{
  byte bVar1;
  int iVar2;
  int iVar3;
  longlong *plVar4;
  longlong lVar5;
  uint uVar6;
  ulonglong uVar7;
  int iVar8;
  
  iVar8 = 0;
  iVar3 = 0x42;
LAB_140053d87:
  uVar6 = (uint)(iVar8 + iVar3) >> 1;
  uVar7 = (ulonglong)uVar6;
  lVar5 = 0;
  do {
    bVar1 = param_2[lVar5 + 7];
    if (bVar1 == (&PTR_s_analysis_limit_1401007e0)[uVar7 * 3][lVar5]) {
      if ((ulonglong)bVar1 == 0) {
        if (((&UNK_1401007e9)[uVar7 * 0x18] & 0x30) == 0) {
          return (longlong *)0x0;
        }
        plVar4 = FUN_140053e20(param_1,param_2,0x140100e28,
                               (longlong)(&PTR_s_analysis_limit_1401007e0 + uVar7 * 3),0);
        return plVar4;
      }
    }
    else if ((uint)(byte)(&DAT_1400fd2b0)[bVar1] !=
             (uint)(byte)(&DAT_1400fd2b0)[(byte)(&PTR_s_analysis_limit_1401007e0)[uVar7 * 3][lVar5]]
            ) break;
    lVar5 = lVar5 + 1;
  } while( true );
  iVar2 = uVar6 + 1;
  if ((int)((uint)(byte)(&DAT_1400fd2b0)[bVar1] -
           (uint)(byte)(&DAT_1400fd2b0)[(byte)(&PTR_s_analysis_limit_1401007e0)[uVar7 * 3][lVar5]])
      < 0) {
    iVar3 = uVar6 - 1;
    iVar2 = iVar8;
  }
  iVar8 = iVar2;
  if (iVar3 < iVar8) {
    return (longlong *)0x0;
  }
  goto LAB_140053d87;
}

