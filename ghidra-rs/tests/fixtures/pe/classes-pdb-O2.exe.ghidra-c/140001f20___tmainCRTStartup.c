
/* WARNING: Removing unreachable block (ram,0x00014000229c) */
/* WARNING: Removing unreachable block (ram,0x0001400020cc) */
/* WARNING: Removing unreachable block (ram,0x0001400020d4) */

int __cdecl __tmainCRTStartup(void)

{
  void *pvVar1;
  uchar *puVar2;
  char **ppcVar3;
  int iVar4;
  int iVar5;
  void *pvVar6;
  char ***pppcVar7;
  FILE *_File;
  int *piVar8;
  char **ppcVar9;
  ulong64 uVar10;
  uchar *puVar11;
  longlong lVar12;
  longlong lVar13;
  bool bVar14;
  _startupinfo local_44;
  
  pvVar1 = StackBase;
  pvVar6 = (void *)0x0;
  LOCK();
  bVar14 = __native_startup_lock == (void *)0x0;
  if (bVar14) {
    __native_startup_lock = pvVar1;
  }
  else {
    pvVar6 = __native_startup_lock;
  }
  UNLOCK();
  if (StackBase != pvVar6 && !bVar14) {
    do {
      Sleep(1000);
      pvVar6 = (void *)0x0;
      LOCK();
      bVar14 = __native_startup_lock == (void *)0x0;
      if (bVar14) {
        __native_startup_lock = pvVar1;
      }
      else {
        pvVar6 = __native_startup_lock;
      }
      UNLOCK();
    } while ((!bVar14) && (pvVar1 != pvVar6));
  }
  if (__native_startup_state == __initializing) {
                    /* WARNING: Subroutine does not return */
    _amsg_exit(0x1f);
  }
  if (__native_startup_state != __uninitialized) {
    DAT_1400705c0 = '\x01';
joined_r0x00014000227f:
    if (bVar14) {
      LOCK();
      __native_startup_lock = (void *)0x0;
      UNLOCK();
    }
    __dyn_tls_init((void *)0x0,2,(void *)0x0);
    ppcVar3 = envp;
    pppcVar7 = __p___initenv();
    *pppcVar7 = ppcVar3;
    iVar4 = main(argc,argv);
    if (managedapp == 0) {
                    /* WARNING: Subroutine does not return */
      exit(iVar4);
    }
    if (DAT_1400705c0 == '\0') {
      _cexit();
    }
    return iVar4;
  }
  __native_startup_state = __initializing;
  _File = (FILE *)__acrt_iob_func(2);
  setvbuf(_File,(char *)0x0,4,0);
  iVar4 = _crt_atexit(safe_flush);
  if (iVar4 != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  _pei386_runtime_relocator();
  _set_invalid_parameter_handler(__mingw_invalidParameterHandler);
  _fpreset();
  __mingw_initltsdrot_force = 1;
  __mingw_initltsdyn_force = 1;
  __mingw_initltssuo_force = 1;
  managedapp = 0;
  __set_app_type(2 - (uint)(__mingw_app_type == 0));
  iVar4 = _fmode;
  piVar8 = (int *)__p__fmode();
  *piVar8 = iVar4;
  iVar4 = _commode;
  piVar8 = (int *)__p__commode();
  *piVar8 = iVar4;
  iVar4 = _setargv();
  if (-1 < iVar4) {
    if (_MINGW_INSTALL_DEBUG_MATHERR == 1) {
      __mingw_setusermatherr(_matherr);
    }
    if (__globallocalestatus == -1) {
      _configthreadlocale(-1);
    }
    iVar4 = _initterm_e(__xi_a,__xi_z);
    if (iVar4 != 0) {
                    /* WARNING: Subroutine does not return */
      _amsg_exit(10);
    }
    local_44.newmode = _newmode;
    iVar5 = __getmainargs(&argc,&argv,&envp,_dowildcard,&local_44);
    iVar4 = argc;
    if (-1 < iVar5) {
      lVar12 = (longlong)argc;
      ppcVar9 = malloc(lVar12 * 8 + 8);
      ppcVar3 = argv;
      if (ppcVar9 != (char **)0x0) {
        if (iVar4 < 1) {
          lVar12 = 0;
        }
        else {
          lVar13 = 0;
          do {
            puVar2 = (uchar *)ppcVar3[lVar13];
            uVar10 = strlen((schar *)puVar2);
            puVar11 = malloc(uVar10 + 1);
            ppcVar9[lVar13] = (char *)puVar11;
            if (puVar11 == (uchar *)0x0) goto LAB_1400022a1;
            memcpyFast(puVar11,puVar2,uVar10 + 1);
            lVar13 = lVar13 + 1;
          } while (lVar12 != lVar13);
        }
        ppcVar9[lVar12] = (char *)0x0;
        argv = ppcVar9;
        SetUnhandledExceptionFilter(cpp_unhandled_exception_filter);
        _initterm(__xc_a,__xc_z);
        __main();
        __native_startup_state = __initialized;
        goto joined_r0x00014000227f;
      }
    }
  }
LAB_1400022a1:
                    /* WARNING: Subroutine does not return */
  _amsg_exit(8);
}

