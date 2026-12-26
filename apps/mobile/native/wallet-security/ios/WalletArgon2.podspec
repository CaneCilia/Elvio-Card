Pod::Spec.new do |s|
  s.name = 'WalletArgon2'
  s.version = '20190702'
  s.summary = 'Argon2 reference implementation for WLT1'
  s.homepage = 'https://github.com/P-H-C/phc-winner-argon2'
  s.license = { :type => 'Apache-2.0 OR CC0-1.0', :file => 'LICENSE' }
  s.author = 'Argon2 authors'
  s.source = { :git => 'https://github.com/P-H-C/phc-winner-argon2.git',
               :commit => '62358ba2123abd17fccf2a108a301d4b52c01a7c' }
  s.ios.deployment_target = '15.0'
  s.source_files = 'include/argon2.h', 'src/*.h', 'src/blake2/*.h',
                   'src/{argon2,core,encoding,ref,thread}.c', 'src/blake2/blake2b.c'
  s.public_header_files = 'include/argon2.h'
  s.pod_target_xcconfig = { 'DEFINES_MODULE' => 'YES' }
end
