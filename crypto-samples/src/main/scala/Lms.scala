package crypto.lms

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.DEROctetString
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.lms.HSSKeyGenerationParameters
import org.bouncycastle.pqc.crypto.lms.HSSKeyPairGenerator
import org.bouncycastle.pqc.crypto.lms.HSSPrivateKeyParameters
import org.bouncycastle.pqc.crypto.lms.HSSSigner
import org.bouncycastle.pqc.crypto.lms.LMOtsParameters
import org.bouncycastle.pqc.crypto.lms.LMSKeyGenerationParameters
import org.bouncycastle.pqc.crypto.lms.LMSKeyPairGenerator
import org.bouncycastle.pqc.crypto.lms.LMSParameters
import org.bouncycastle.pqc.crypto.lms.LMSPrivateKeyParameters
import org.bouncycastle.pqc.crypto.lms.LMSSigner
import org.bouncycastle.pqc.crypto.lms.LMSigParameters
import org.bouncycastle.pqc.jcajce.interfaces.LMSPrivateKey
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.LMSHSSKeyGenParameterSpec
import org.bouncycastle.pqc.jcajce.spec.LMSKeyGenParameterSpec

object LmsSamples {
  private val message: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)

  def lmsWithJcaBouncyCastlePqcProvider(): Long = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BCPQC")
    keyPairGenerator.initialize(
      new LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4),
      new SecureRandom()
    )
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("LMS", "BCPQC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
    keyPair.getPrivate.asInstanceOf[LMSPrivateKey].getUsagesRemaining
  }

  def lmsWithJcaBouncyCastleProvider(): Boolean = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BC")
    keyPairGenerator.initialize(LMSKeyGenParameterSpec.fromNames("lms-sha256-n32-h10", "sha256-n32-w2"), new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("LMS", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("LMS", "BC")
    val publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic.getEncoded))
    val verifier = Signature.getInstance("LMS", "BC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def hssWithJcaBouncyCastleProvider(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BC")
    keyPairGenerator.initialize(
      new LMSHSSKeyGenParameterSpec(
        new LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h10, LMOtsParameters.sha256_n32_w4),
        new LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4)
      ),
      new SecureRandom()
    )
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("LMS", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def lmsWithJdkHssLmsVerification(): Boolean = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BC")
    keyPairGenerator.initialize(
      new LMSHSSKeyGenParameterSpec(
        new LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w8)
      )
    )
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("LMS", "BC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val bouncyCastlePublicKeyInfo = SubjectPublicKeyInfo.getInstance(keyPair.getPublic.getEncoded)
    val rfc8708PublicKeyInfo = new SubjectPublicKeyInfo(
      bouncyCastlePublicKeyInfo.getAlgorithm,
      new DEROctetString(bouncyCastlePublicKeyInfo.getPublicKeyData.getBytes)
    )
    val keyFactory = KeyFactory.getInstance("HSS/LMS")
    val publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(rfc8708PublicKeyInfo.getEncoded))
    val verifier = Signature.getInstance("HSS/LMS")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def lmsWithBouncyCastleLightweight(): Boolean = {
    val keyPairGenerator = new LMSKeyPairGenerator()
    keyPairGenerator.init(
      new LMSKeyGenerationParameters(
        new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4),
        new SecureRandom()
      )
    )
    val keyPair = keyPairGenerator.generateKeyPair()
    val privateKey = keyPair.getPrivate.asInstanceOf[LMSPrivateKeyParameters]

    val signer = new LMSSigner()
    signer.init(true, privateKey)
    val signature = signer.generateSignature(message)

    val verifier = new LMSSigner()
    verifier.init(false, privateKey.getPublicKey)
    verifier.verifySignature(message, signature)
  }

  def hssWithBouncyCastleLightweight(): Boolean = {
    val keyPairGenerator = new HSSKeyPairGenerator()
    keyPairGenerator.init(
      new HSSKeyGenerationParameters(
        Array(
          new LMSParameters(LMSigParameters.lms_sha256_n32_h10, LMOtsParameters.sha256_n32_w4),
          new LMSParameters(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w2)
        ),
        new SecureRandom()
      )
    )
    val keyPair = keyPairGenerator.generateKeyPair()
    val privateKey = keyPair.getPrivate.asInstanceOf[HSSPrivateKeyParameters]

    val signer = new HSSSigner()
    signer.init(true, privateKey)
    val signature = signer.generateSignature(message)

    val verifier = new HSSSigner()
    verifier.init(false, privateKey.getPublicKey)
    verifier.verifySignature(message, signature)
  }

  def lmsWithBouncyCastleCertificateSigner(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BC")
    keyPairGenerator.initialize(new LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4))
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = new JcaContentSignerBuilder("LMS").setProvider("BC").build(keyPair.getPrivate)
    val name = new X500Name("CN=Sample LMS Certificate")
    val notBefore = new Date()
    val notAfter = new Date(notBefore.getTime + 365L * 24 * 60 * 60 * 1000)
    val certificate = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.getPublic)
      .build(contentSigner)
    certificate.getEncoded
  }

  def lmsWithBouncyCastleCmsSignedData(): Array[Byte] = {
    Security.addProvider(new BouncyCastleProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("LMS", "BC")
    keyPairGenerator.initialize(new LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4))
    val keyPair = keyPairGenerator.generateKeyPair()
    val keyIdentifier = new JcaX509ExtensionUtils().createSubjectKeyIdentifier(keyPair.getPublic).getKeyIdentifier
    val generator = new CMSSignedDataGenerator()
    generator.addSignerInfoGenerator(
      new JcaSimpleSignerInfoGeneratorBuilder()
        .setProvider("BC")
        .setContentDigest(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256))
        .build("LMS", keyPair.getPrivate, keyIdentifier)
    )
    generator.generate(new CMSProcessableByteArray(message), true).getEncoded
  }

  def lmsWithBouncyCastleAlgorithmIdentifierFinder(): String = {
    val algorithmIdentifier = new DefaultSignatureAlgorithmIdentifierFinder().find("LMS")
    algorithmIdentifier.getAlgorithm.getId
  }
}
