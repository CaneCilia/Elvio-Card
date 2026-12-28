import { VaultSession } from '../src/core/security/VaultSession';

it('rejects overlapping saves and ignores completion after lock', async () => {
  let finish!: () => void;
  const native = {
    saveNote: jest.fn(
      () =>
        new Promise<void>(resolve => {
          finish = resolve;
        }),
    ),
    lock: jest.fn().mockResolvedValue(undefined),
  };
  const session = new VaultSession(native, 'first');
  const pending = session.saveNote('sample');
  await expect(session.saveNote('duplicate')).rejects.toThrow();
  const closing = session.lock();
  expect(session.isActive()).toBe(false);
  await Promise.all([closing, session.lock()]);
  expect(native.lock).toHaveBeenCalledTimes(1);
  expect(native.lock).toHaveBeenCalledWith('first');
  finish();
  await expect(pending).rejects.toThrow('Vault locked');
  await expect(session.saveNote('late')).rejects.toThrow();
  expect(native.saveNote).toHaveBeenCalledTimes(1);
});

it('stays closed when native lock fails and permits a lock retry', async () => {
  const native = {
    saveNote: jest.fn(),
    lock: jest
      .fn()
      .mockRejectedValueOnce(new Error())
      .mockResolvedValue(undefined),
  };
  const session = new VaultSession(native, 'first');
  await expect(session.lock()).rejects.toThrow('Native lock failed');
  await expect(session.saveNote('late')).rejects.toThrow();
  await session.lock();
  expect(native.lock).toHaveBeenCalledTimes(2);
  expect(native.saveNote).not.toHaveBeenCalled();
});
