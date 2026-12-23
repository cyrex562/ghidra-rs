
/* WARNING: Removing unreachable block (ram,0x0040208c) */
/* WARNING: Removing unreachable block (ram,0x0040209e) */

int __cdecl __tmainCRTStartup(void)

{
  void *pvVar1;
  uchar *puVar2;
  char **ppcVar3;
  void *pvVar4;
  char ***pppcVar5;
  int iVar6;
  FILE *pFVar7;
  int *piVar8;
  int iVar9;
  char **ppcVar10;
  uint uVar11;
  uchar *puVar12;
  bool bVar13;
  _startupinfo _Stack_1c;
  void *local_18;
  code *local_14;
  
  pvVar1 = StackBase;
  local_18 = ExceptionList;
  local_14 = __mingw_SEH_error_handler;
  ExceptionList = &local_18;
  pvVar4 = (void *)0x0;
  LOCK();
  bVar13 = __native_startup_lock == (void *)0x0;
  if (bVar13) {
    __native_startup_lock = pvVar1;
  }
  else {
    pvVar4 = __native_startup_lock;
  }
  UNLOCK();
  if (StackBase != pvVar4 && !bVar13) {
    do {
      Sleep(1000);
      pvVar4 = (void *)0x0;
      LOCK();
      bVar13 = __native_startup_lock == (void *)0x0;
      if (bVar13) {
        __native_startup_lock = pvVar1;
      }
      else {
        pvVar4 = __native_startup_lock;
      }
      UNLOCK();
    } while ((!bVar13) && (pvVar1 != pvVar4));
  }
  if (__native_startup_state == __initializing) {
                    /* WARNING: Subroutine does not return */
    _amsg_exit(0x1f);
  }
  if (__native_startup_state != __uninitialized) {
    DAT_00442104 = '\x01';
joined_r0x00402081:
    if (bVar13) {
      LOCK();
      __native_startup_lock = (void *)0x0;
      UNLOCK();
    }
    __dyn_tls_init((void *)0x0,2,(void *)0x0);
    ppcVar3 = envp;
    pppcVar5 = __p___initenv();
    *pppcVar5 = ppcVar3;
    iVar6 = main(argc,argv);
    if (managedapp == 0) {
      iVar6 = exit(iVar6);
      return iVar6;
    }
    if (DAT_00442104 == '\0') {
      __cexit();
    }
    ExceptionList = local_18;
    return iVar6;
  }
  __native_startup_state = __initializing;
  pFVar7 = (FILE *)___acrt_iob_func(2);
  setvbuf(pFVar7,(char *)0x0,4,0);
  iVar6 = __crt_atexit(safe_flush);
  if (iVar6 != 0) {
    iVar6 = abort();
    return iVar6;
  }
  _pei386_runtime_relocator();
  __set_invalid_parameter_handler(__mingw_invalidParameterHandler);
  _fpreset();
  __mingw_initltsdrot_force = 1;
  __mingw_initltsdyn_force = 1;
  __mingw_initltssuo_force = 1;
  managedapp = 0;
  ___set_app_type(2 - (uint)(__mingw_app_type == 0));
  iVar6 = _fmode;
  piVar8 = (int *)___p__fmode();
  *piVar8 = iVar6;
  iVar6 = _commode;
  piVar8 = (int *)___p__commode();
  *piVar8 = iVar6;
  iVar6 = _setargv();
  if (-1 < iVar6) {
    if (_MINGW_INSTALL_DEBUG_MATHERR == 1) {
      __mingw_setusermatherr(_matherr);
    }
    if (__globallocalestatus == -1) {
      __configthreadlocale(-1);
    }
    iVar6 = __initterm_e(__xi_a,__xi_z);
    if (iVar6 != 0) {
                    /* WARNING: Subroutine does not return */
      _amsg_exit(10);
    }
    _Stack_1c.newmode = _newmode;
    iVar9 = __getmainargs(&argc,&argv,&envp,_dowildcard,&_Stack_1c);
    iVar6 = argc;
    if ((-1 < iVar9) &&
       (ppcVar10 = (char **)malloc(argc * 4 + 4), ppcVar3 = argv, ppcVar10 != (char **)0x0)) {
      if (iVar6 < 1) {
        iVar6 = 0;
      }
      else {
        iVar9 = 0;
        do {
          puVar2 = (uchar *)ppcVar3[iVar9];
          uVar11 = strlen((schar *)puVar2);
          puVar12 = (uchar *)malloc(uVar11 + 1);
          ppcVar10[iVar9] = (char *)puVar12;
          if (puVar12 == (uchar *)0x0) goto LAB_004020a3;
          memcpyFast(puVar12,puVar2,uVar11 + 1);
          iVar9 = iVar9 + 1;
        } while (iVar6 != iVar9);
      }
      ppcVar10[iVar6] = (char *)0x0;
      argv = ppcVar10;
      SetUnhandledExceptionFilter(cpp_unhandled_exception_filter);
      __initterm(__xc_a,__xc_z);
      __main();
      __native_startup_state = __initialized;
      goto joined_r0x00402081;
    }
  }
LAB_004020a3:
                    /* WARNING: Subroutine does not return */
  _amsg_exit(8);
}

