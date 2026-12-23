
bool __cdecl
exception_spec_can_catch
          (long64 param_1,uchar *param_2,uchar param_3,__shim_type_info_conflict *param_4,
          void *param_5,_Unwind_Exception *param_6,ulong64 param_7)

{
  byte bVar1;
  char cVar2;
  longlong *plVar3;
  byte bVar4;
  byte bVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  byte *pbVar8;
  uchar *local_48;
  
  if (param_2 == (uchar *)0x0) {
    __cxa_begin_catch(param_6);
                    /* WARNING: Subroutine does not return */
    std::terminate();
  }
  bVar4 = param_3 & 0xf;
  pbVar8 = param_2 + ~param_1;
  bVar5 = 0;
  uVar6 = 0;
  do {
    do {
      bVar1 = *pbVar8;
      pbVar8 = pbVar8 + 1;
      uVar7 = uVar6 | (ulonglong)(bVar1 & 0x7f) << (bVar5 & 0x3f);
      bVar5 = bVar5 + 7;
      uVar6 = uVar7;
    } while ((char)bVar1 < '\0');
    if (uVar7 == 0) break;
    if ((0xc < bVar4) || ((((byte)(0x1c1d >> bVar4) ^ 1) & 1) != 0)) {
      __cxa_begin_catch(param_6);
                    /* WARNING: Subroutine does not return */
      std::__terminate((_func___cdecl_void *)param_6[-1].exception_cleanup);
    }
    local_48 = param_2 + *(longlong *)(&DAT_140056ba0 + (ulonglong)bVar4 * 8) * uVar7;
    plVar3 = (longlong *)readEncodedPointer(&local_48,param_3,param_7);
    local_48 = param_5;
    cVar2 = (**(code **)(*plVar3 + 0x20))(plVar3,param_4,&local_48);
    bVar5 = 0;
    uVar6 = 0;
  } while (cVar2 == '\0');
  return uVar7 == 0;
}

